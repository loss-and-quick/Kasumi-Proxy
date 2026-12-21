// ============================================================
// ProxyGroupEditorSheet.tsx
// Create/edit one proxy group: name, engine, Manual/Auto mode, membership
// (an explicit member list, or a live union of organizational folders and
// subscriptions sharing one optional name filter), Manual selection, and
// Auto probe options. Membership resolution and validation are Rust/WASM's
// — this sheet only edits the draft and renders the domain's resolution of
// it. A subscription-owned (provider) group opens read-only with a
// clone-as-editable path.
// ============================================================

import { useEffect, useId, useMemo, useState } from "react";
import { Btn, EmojiLead, Field, Icon, Segmented, Select, Sheet } from "../../components";
import type { ProxyGroupMode } from "../../generated/bindings";
import { useT } from "../../i18n";
import type { AppState, ProxyGroup } from "../../lib/bridge";
import { bridge } from "../../lib/bridge-provider";
import { profileAddress, profilePort } from "../../lib/profile-utils";
import { uid } from "../../lib/utils";
import { useAppStore } from "../../store/useAppStore";
import { ProfilePickerSheet } from "../profiles/ProfilePicker";
import { draftResolutionKey, useAppStateSnapshot, useResolvedProxyGroupMembers } from "./hooks";
import {
  displayMembers,
  groupDraftSaveBlocker,
  isPreservedSelection,
  membersForSave,
  membershipSources,
  memberUnavailableReasons,
  selectDraftMember,
  unavailableReasonText,
} from "./labels";
import { ProxyGroupMemberRow } from "./ProxyGroupMemberRow";

type MembershipKind = "explicit" | "dynamic";

/** The membership an editor draft persists for a source pick. It keeps the
 *  dynamic shape (and the shared filter) even with no source picked, so
 *  removing the last one does not silently switch to Explicit; saving stays
 *  blocked until a source is back. A single kind keeps the legacy
 *  folder/subscription variant the list already displays. */
function draftMembership(
  folderIds: readonly string[],
  subIds: readonly string[],
  filter: string | null,
): ProxyGroup["membership"] {
  if (folderIds.length > 0 && subIds.length > 0) {
    return { kind: "dynamic", folderIds: [...folderIds], subIds: [...subIds], filter };
  }
  if (folderIds.length > 0) return { kind: "folder", folderIds: [...folderIds], filter };
  if (subIds.length > 0) return { kind: "subscription", subIds: [...subIds], filter };
  return { kind: "dynamic", folderIds: [], subIds: [], filter };
}

function newProxyGroup(): ProxyGroup {
  return {
    id: uid(),
    name: "",
    engine: "xray",
    origin: { kind: "user" },
    mode: "manual",
    membership: { kind: "explicit" },
    members: [],
    selectedMemberKey: null,
    probeUrl: null,
    probeIntervalSecs: null,
  };
}

/** The state the draft resolves against: the stored groups with this draft
 *  in its own group's place, so a not-yet-saved group resolves exactly like
 *  a saved one would. */
function candidateState(snapshot: AppState, draft: ProxyGroup): AppState {
  return {
    ...snapshot,
    proxyGroups: [...(snapshot.proxyGroups ?? []).filter((g) => g.id !== draft.id), draft],
  };
}

/** A real multi-select for one source kind: the picked entries listed (each
 *  removable), plus an add dropdown of what is still available. Folders and
 *  subscriptions are independent lists, so a group can mix them. */
function SourceMultiSelect({
  label,
  addLabel,
  options,
  selected,
  disabled,
  onChange,
}: {
  label: string;
  addLabel: string;
  options: { id: string; name: string }[];
  selected: string[];
  disabled?: boolean;
  onChange: (ids: string[]) => void;
}) {
  const t = useT();
  const remaining = options.filter((o) => !selected.includes(o.id));
  return (
    <div style={{ marginTop: 10, minWidth: 0 }}>
      <div className="field-label">{label}</div>
      {selected.length === 0 && <div className="hint">{t("common.none")}</div>}
      {selected.map((id) => {
        const name = options.find((o) => o.id === id)?.name ?? id;
        return (
          <div key={id} style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0 }}>
            <span
              style={{
                flex: 1,
                minWidth: 0,
                overflow: "hidden",
                textOverflow: "ellipsis",
                whiteSpace: "nowrap",
              }}
            >
              {name}
            </span>
            {!disabled && (
              <Btn
                variant="text"
                sm
                icon="close"
                aria-label={t("proxyGroups.editor.removeSource", { name })}
                onClick={() => onChange(selected.filter((x) => x !== id))}
              />
            )}
          </div>
        );
      })}
      {!disabled && remaining.length > 0 && (
        <Select
          value=""
          placeholder={addLabel}
          options={remaining.map((o) => ({ value: o.id, label: o.name }))}
          onChange={(id) => {
            if (id) onChange([...selected, id]);
          }}
        />
      )}
    </div>
  );
}

export function ProxyGroupEditorSheet({
  groupId,
  onClose,
  onCloneAsEditable,
}: {
  groupId: string | null;
  onClose: () => void;
  onCloneAsEditable: (group: ProxyGroup) => void;
}) {
  const t = useT();
  const stored = useAppStore((s) =>
    groupId ? (s.proxyGroups ?? []).find((g) => g.id === groupId) : undefined,
  );
  const folders = useAppStore((s) => s.groups);
  const subscriptions = useAppStore((s) => s.subscriptions);
  const profiles = useAppStore((s) => s.profiles);
  const upsertProxyGroup = useAppStore((s) => s.upsertProxyGroup);
  const snapshot = useAppStateSnapshot();
  const selectionRadioName = useId();

  const providerOwned = stored?.origin.kind === "subscription";
  const [draft, setDraft] = useState<ProxyGroup>(() => stored ?? newProxyGroup());
  const [pickingMember, setPickingMember] = useState(false);
  const [filterValid, setFilterValid] = useState<boolean | null>(null);

  const sources = membershipSources(draft.membership);
  const membershipKind: MembershipKind =
    draft.membership.kind === "explicit" ? "explicit" : "dynamic";
  const filterText = membershipKind === "explicit" ? "" : (sources.filter ?? "");
  const hasSources = sources.folderIds.length + sources.subIds.length > 0;

  // The filter is a regex the domain compiles; ask it before offering Save.
  useEffect(() => {
    if (membershipKind === "explicit" || !filterText.trim()) {
      setFilterValid(true);
      return;
    }
    let alive = true;
    const timer = setTimeout(() => {
      bridge
        .validateFilterRegex(filterText)
        .then((ok) => alive && setFilterValid(ok))
        .catch(() => alive && setFilterValid(false));
    }, 300);
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, [filterText, membershipKind]);

  // The snapshot identity is stable until a slice changes (see hooks.ts),
  // so the candidate rebuilds only when the draft or a slice actually did.
  const resolutionState = useMemo(() => candidateState(snapshot, draft), [snapshot, draft]);
  const draftKey = useMemo(() => draftResolutionKey(draft), [draft]);
  const {
    resolved,
    error: resolveError,
    loading: resolving,
  } = useResolvedProxyGroupMembers(resolutionState, draft.id, draftKey);

  const set = (patch: Partial<ProxyGroup>) => setDraft((d) => ({ ...d, ...patch }));

  const setMembershipKind = (kind: MembershipKind) => {
    if (kind === "explicit") {
      set({ membership: { kind: "explicit" } });
      return;
    }
    // Keep what is already picked. A fresh switch starts empty: pre-picking
    // the first folder would silently include members the user never chose.
    set({
      membership: draftMembership(sources.folderIds, sources.subIds, sources.filter),
    });
  };

  const setSources = (next: { folderIds?: string[]; subIds?: string[] }) => {
    set({
      membership: draftMembership(
        next.folderIds ?? sources.folderIds,
        next.subIds ?? sources.subIds,
        sources.filter,
      ),
    });
  };

  const setFilter = (value: string) => {
    if (membershipKind === "explicit") return;
    set({
      membership: draftMembership(sources.folderIds, sources.subIds, value.trim() ? value : null),
    });
  };

  // The resolver's member-availability judgement for the CURRENT draft
  // (fingerprint-guarded above): the picker hides these by default and
  // disables them when shown, and adding one is refused here too so a
  // pick racing a resolution reload cannot sneak in. Members already in
  // the list are untouched — they stay visible above whatever the filter
  // says, for removal and diagnosis.
  const unavailableReasons = resolved
    ? memberUnavailableReasons(resolved.unavailable, (e) =>
        // The named profile may be a chain hop; fall back to its id.
        unavailableReasonText(
          e,
          t,
          (id) => profiles.find((x) => x.meta.id === id)?.meta.remarks ?? id,
        ),
      )
    : undefined;
  // Picking is only as good as the current resolution: while it is pending
  // or failed, availability is unknown, so new picks are refused (existing
  // authored members stay visible for removal/diagnosis).
  const availabilityKnown = resolved != null && !resolveError && !resolving;

  const addMember = (profileId: string) => {
    if (!availabilityKnown || unavailableReasons?.has(profileId)) return;
    const profile = profiles.find((p) => p.meta.id === profileId);
    if (!profile || draft.members.some((m) => m.profileId === profileId)) return;
    // The identity snapshot is copied from the profile the user picked; the
    // domain re-resolves it (and refreshes it) on every read, so a profile
    // recreated by a refresh still finds its member.
    set({
      members: [
        ...draft.members,
        {
          key: uid(),
          profileId,
          identity: {
            protocol: profile.protocol,
            address: profileAddress(profile),
            port: profilePort(profile),
            remarks: profile.meta.remarks,
          },
          sourceTag: null,
        },
      ],
    });
  };

  const moveMember = (key: string, delta: number) => {
    const idx = draft.members.findIndex((m) => m.key === key);
    const to = idx + delta;
    if (idx < 0 || to < 0 || to >= draft.members.length) return;
    const members = [...draft.members];
    const [moved] = members.splice(idx, 1);
    members.splice(to, 0, moved);
    set({ members });
  };

  const removeMember = (key: string) => {
    set({
      members: draft.members.filter((m) => m.key !== key),
      selectedMemberKey: draft.selectedMemberKey === key ? null : draft.selectedMemberKey,
    });
  };

  const excludedReason = (profileId: string) =>
    resolved?.excluded.find((e) => e.profileId === profileId)?.reason;

  const shownMembers =
    membershipKind === "explicit"
      ? draft.members.map((m) => resolved?.members.find((r) => r.key === m.key) ?? m)
      : displayMembers(resolved?.members ?? null, draft.members);

  // Saving persists the members of the CURRENT domain resolution — for
  // explicit lists too, whose drafted profile ids a subscription refresh may
  // have re-created (identity re-signing is the domain's, via resolution).
  // Saving is therefore blocked while that resolution is in flight, failed,
  // or belongs to an older draft (rapid filter/source edits). A Manual
  // selection the current list no longer contains blocks too.
  const selectedKey = draft.mode === "manual" ? draft.selectedMemberKey : null;
  // A stored selection the domain itself keeps unresolved (its member left
  // the source after a refresh) does not block unrelated edits; only a
  // selection this draft stranded does.
  const selectionStale =
    selectedKey != null &&
    resolved != null &&
    !shownMembers.some((m) => m.key === selectedKey) &&
    !isPreservedSelection(stored, draft);
  const saveBlocker = groupDraftSaveBlocker({
    name: draft.name,
    filterValid,
    resolving,
    resolveFailed: resolveError != null,
    hasCurrentResolution: resolved != null,
    selectionStale,
  });
  const canSave =
    !providerOwned && saveBlocker === null && (membershipKind === "explicit" || hasSources);

  const save = () => {
    if (saveBlocker !== null) return;
    if (membershipKind === "dynamic" && !hasSources) return;
    const group: ProxyGroup = {
      ...draft,
      name: draft.name.trim(),
      origin: { kind: "user" },
      selectedMemberKey: draft.mode === "manual" ? draft.selectedMemberKey : null,
      probeUrl: draft.mode === "autoLatency" ? draft.probeUrl || null : null,
      probeIntervalSecs: draft.mode === "autoLatency" ? draft.probeIntervalSecs || null : null,
      // The current resolution's members: profile ids re-signed by identity
      // and dynamic keys resigned deterministically, exactly as the domain's
      // own fixup maintains the stored list on write — unless the resolution
      // is empty, which must not erase stored snapshots (see membersForSave).
      members: membersForSave(resolved?.members ?? null, draft.members),
    };
    void upsertProxyGroup(group).then(onClose, () => {});
  };

  return (
    <Sheet
      open
      title={
        providerOwned
          ? t("proxyGroups.editor.providerTitle")
          : stored
            ? t("proxyGroups.editor.editTitle")
            : t("proxyGroups.editor.newTitle")
      }
      onClose={onClose}
      headRight={
        providerOwned ? undefined : (
          <Btn variant="filled" sm icon="check" onClick={save} disabled={!canSave}>
            {t("proxyGroups.editor.save")}
          </Btn>
        )
      }
    >
      {providerOwned && (
        <div className="hint" style={{ marginBottom: 10 }}>
          {t("proxyGroups.editor.providerHint")}
        </div>
      )}

      <Field
        label={t("proxyGroups.editor.name")}
        value={draft.name}
        onChange={(name) => set({ name })}
        readOnly={providerOwned}
        mono={false}
      />

      <Segmented<ProxyGroupMode | "engine-xray" | "engine-singbox">
        ariaLabel={t("proxyGroups.editor.engine")}
        disabled={providerOwned}
        value={draft.engine === "sing-box" ? "engine-singbox" : "engine-xray"}
        onChange={(v) => set({ engine: v === "engine-singbox" ? "sing-box" : "xray" })}
        label={t("proxyGroups.editor.engine")}
        options={[
          { value: "engine-xray", label: t("proxyGroups.engine.xray") },
          { value: "engine-singbox", label: t("proxyGroups.engine.singBox") },
        ]}
      />
      <div style={{ height: 12 }} />

      <Segmented<ProxyGroupMode>
        ariaLabel={t("proxyGroups.editor.mode")}
        disabled={providerOwned}
        value={draft.mode}
        onChange={(mode) =>
          set({
            mode,
            selectedMemberKey: mode === "manual" ? draft.selectedMemberKey : null,
          })
        }
        label={t("proxyGroups.editor.mode")}
        options={[
          { value: "manual", label: t("proxyGroups.mode.manual") },
          { value: "autoLatency", label: t("proxyGroups.mode.auto") },
        ]}
      />
      <div style={{ height: 12 }} />

      <Segmented<MembershipKind>
        ariaLabel={t("proxyGroups.editor.membership")}
        disabled={providerOwned}
        value={membershipKind}
        onChange={setMembershipKind}
        label={t("proxyGroups.editor.membership")}
        options={[
          { value: "explicit", label: t("proxyGroups.membership.explicit") },
          {
            value: "dynamic",
            label: t("proxyGroups.membership.sources"),
            disabled: folders.length === 0 && subscriptions.length === 0,
          },
        ]}
      />

      {membershipKind === "dynamic" && (
        <>
          <SourceMultiSelect
            label={t("proxyGroups.membership.folderCount", { count: sources.folderIds.length })}
            addLabel={t("proxyGroups.editor.addFolder")}
            options={folders.map((g) => ({ id: g.id, name: g.name }))}
            selected={sources.folderIds}
            disabled={providerOwned}
            onChange={(folderIds) => setSources({ folderIds })}
          />
          <SourceMultiSelect
            label={t("proxyGroups.membership.subscriptionCount", {
              count: sources.subIds.length,
            })}
            addLabel={t("proxyGroups.editor.addSubscription")}
            options={subscriptions.map((s) => ({ id: s.id, name: s.remarks.trim() || s.id }))}
            selected={sources.subIds}
            disabled={providerOwned}
            onChange={(subIds) => setSources({ subIds })}
          />
          {!hasSources && (
            <div className="hint warn" style={{ marginTop: 8 }}>
              {t("proxyGroups.editor.noSource")}
            </div>
          )}
        </>
      )}
      {membershipKind !== "explicit" && (
        <Field
          label={t("proxyGroups.editor.filter")}
          value={filterText}
          onChange={setFilter}
          readOnly={providerOwned}
          mono={false}
          placeholder={t("proxyGroups.editor.filterPh")}
          hint={t("proxyGroups.editor.filterHint")}
          error={filterValid === false ? t("proxyGroups.editor.filterInvalid") : undefined}
        />
      )}

      {draft.mode === "autoLatency" && (
        <>
          <div style={{ height: 12 }} />
          <Field
            label={t("proxyGroups.editor.probeUrl")}
            value={draft.probeUrl ?? ""}
            onChange={(v) => set({ probeUrl: v.trim() ? v : null })}
            readOnly={providerOwned}
            placeholder={t("proxyGroups.editor.probeUrlPh")}
          />
          <Field
            label={t("proxyGroups.editor.probeInterval")}
            value={draft.probeIntervalSecs ?? ""}
            onChange={(v) => {
              const n = Number.parseInt(v, 10);
              set({ probeIntervalSecs: Number.isFinite(n) && n > 0 ? n : null });
            }}
            readOnly={providerOwned}
            type="number"
            placeholder={t("proxyGroups.editor.probeIntervalPh")}
            hint={t("proxyGroups.editor.probeIntervalHint")}
          />
        </>
      )}

      <div className="field-label" style={{ marginTop: 16 }}>
        {t("proxyGroups.editor.members")}
      </div>
      {resolveError && (
        <div className="hint warn" style={{ marginBottom: 8 }}>
          {t("proxyGroups.editor.resolveFailed", { error: resolveError })}
        </div>
      )}
      {resolved?.truncated && (
        <div className="hint warn" style={{ marginBottom: 8 }}>
          {t("proxyGroups.editor.truncated")}
        </div>
      )}
      {saveBlocker === "selection" && (
        <div className="hint warn" style={{ marginBottom: 8 }}>
          {t("proxyGroups.editor.selectionStale")}
        </div>
      )}
      {shownMembers.length === 0 && (
        <div className="hint" style={{ marginBottom: 8 }}>
          {t("proxyGroups.editor.noMembers")}
        </div>
      )}
      <div
        {...(draft.mode === "manual"
          ? { role: "radiogroup" as const, "aria-label": t("proxyGroups.editor.members") }
          : {})}
      >
        {shownMembers.map((member, index) => (
          <ProxyGroupMemberRow
            key={member.key}
            member={member}
            radioName={selectionRadioName}
            draftSelected={
              draft.mode === "manual" &&
              (draft.selectedMemberKey ?? shownMembers[0]?.key) === member.key
            }
            onSelectDraft={
              providerOwned || draft.mode !== "manual"
                ? undefined
                : () => set(selectDraftMember(draft.members, member))
            }
            onRemove={
              providerOwned || membershipKind !== "explicit"
                ? undefined
                : () => removeMember(member.key)
            }
            onMoveUp={
              providerOwned || membershipKind !== "explicit" || index === 0
                ? undefined
                : () => moveMember(member.key, -1)
            }
            onMoveDown={
              providerOwned || membershipKind !== "explicit" || index === shownMembers.length - 1
                ? undefined
                : () => moveMember(member.key, 1)
            }
            excludedReason={member.profileId ? excludedReason(member.profileId) : undefined}
          />
        ))}
      </div>
      {resolved?.excluded.map((e) => {
        const profile = profiles.find((p) => p.meta.id === e.profileId);
        return (
          <div key={e.profileId} className="hint warn" style={{ marginTop: 4 }}>
            <Icon name="warning" />{" "}
            <EmojiLead text={`${profile?.meta.remarks ?? e.profileId} — ${e.reason}`} />
          </div>
        );
      })}

      {membershipKind === "explicit" && !providerOwned && (
        <Btn
          variant="tonal"
          sm
          icon="add"
          onClick={() => setPickingMember(true)}
          style={{ marginTop: 10 }}
        >
          {t("proxyGroups.editor.addMember")}
        </Btn>
      )}

      {providerOwned && stored && (
        <div style={{ marginTop: 16 }}>
          <Btn variant="filled" icon="content_copy" onClick={() => onCloneAsEditable(stored)}>
            {t("proxyGroups.editor.cloneAsEditable")}
          </Btn>
          <div className="hint" style={{ marginTop: 6 }}>
            {t("proxyGroups.editor.cloneAsEditableHint")}
          </div>
        </div>
      )}

      {pickingMember && (
        <ProfilePickerSheet
          title={t("proxyGroups.editor.addMember")}
          value=""
          availabilityBlocked={unavailableReasons}
          availabilityKnown={availabilityKnown}
          availabilityStatus={
            resolveError
              ? t("profilePicker.availabilityFailed", { error: resolveError })
              : resolving
                ? t("profilePicker.availabilityPending")
                : undefined
          }
          onPick={addMember}
          onClose={() => setPickingMember(false)}
        />
      )}
    </Sheet>
  );
}
