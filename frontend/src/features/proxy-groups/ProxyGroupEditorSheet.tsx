// ============================================================
// ProxyGroupEditorSheet.tsx
// Create/edit one proxy group: name, engine, Manual/Auto mode, membership
// (explicit list, organizational folder, or subscription, with an optional
// name filter), Manual selection, and Auto probe options. Membership
// resolution and validation are Rust/WASM's — this sheet only edits the
// draft and renders the domain's resolution of it. A subscription-owned
// (provider) group opens read-only with a clone-as-editable path.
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
  isSubscriptionSourced,
  membersForSave,
  memberUnavailableReasons,
  unavailableReasonText,
} from "./labels";
import { ProxyGroupMemberRow } from "./ProxyGroupMemberRow";

type MembershipKind = "explicit" | "folder" | "subscription";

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

  const membershipKind: MembershipKind = draft.membership.kind;
  const filterText = draft.membership.kind === "explicit" ? "" : (draft.membership.filter ?? "");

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
    } else if (kind === "folder") {
      set({
        membership: {
          kind: "folder",
          folderId:
            draft.membership.kind === "folder" ? draft.membership.folderId : (folders[0]?.id ?? ""),
          filter: filterText || null,
        },
      });
    } else {
      set({
        membership: {
          kind: "subscription",
          subId:
            draft.membership.kind === "subscription"
              ? draft.membership.subId
              : (subscriptions[0]?.id ?? ""),
          filter: filterText || null,
        },
      });
    }
  };

  const setFilter = (value: string) => {
    if (draft.membership.kind === "explicit") return;
    set({
      membership: { ...draft.membership, filter: value.trim() ? value : null },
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
      : displayMembers(resolved?.members ?? null, draft.members, isSubscriptionSourced(draft));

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
  const canSave = !providerOwned && saveBlocker === null;

  const save = () => {
    if (saveBlocker !== null) return;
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
      members: membersForSave(
        resolved?.members ?? null,
        draft.members,
        isSubscriptionSourced(draft),
      ),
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
            value: "folder",
            label: t("proxyGroups.membership.folder"),
            disabled: folders.length === 0,
          },
          {
            value: "subscription",
            label: t("proxyGroups.membership.subscription"),
            disabled: subscriptions.length === 0,
          },
        ]}
      />

      {membershipKind === "folder" && (
        <Select
          label={t("proxyGroups.membership.folder")}
          value={draft.membership.kind === "folder" ? draft.membership.folderId : ""}
          disabled={providerOwned}
          onChange={(folderId) =>
            set({
              membership: {
                kind: "folder",
                folderId,
                filter: draft.membership.kind === "folder" ? draft.membership.filter : null,
              },
            })
          }
          options={folders.map((g) => ({ value: g.id, label: g.name }))}
        />
      )}
      {membershipKind === "subscription" && (
        <Select
          label={t("proxyGroups.membership.subscription")}
          value={draft.membership.kind === "subscription" ? draft.membership.subId : ""}
          disabled={providerOwned}
          onChange={(subId) =>
            set({
              membership: {
                kind: "subscription",
                subId,
                filter: draft.membership.kind === "subscription" ? draft.membership.filter : null,
              },
            })
          }
          options={subscriptions.map((s) => ({
            value: s.id,
            label: s.remarks.trim() || s.id,
          }))}
        />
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
                : () => set({ selectedMemberKey: member.key })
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
