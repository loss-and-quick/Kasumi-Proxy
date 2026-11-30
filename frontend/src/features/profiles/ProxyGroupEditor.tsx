// ============================================================
// features/profiles/ProxyGroupEditor.tsx
// Sheet for creating and editing native ProxyGroups.
// ============================================================

import { useEffect, useMemo, useState } from "react";
import {
  Btn,
  Field,
  GroupPicker,
  Icon,
  IconBtn,
  ListRow,
  Segmented,
  Sheet,
} from "../../components";
import type {
  CoreEngine,
  Profile,
  ProxyGroup,
  ProxyGroup_Serialize,
  ProxyGroupMember_Serialize as ProxyGroupMember,
  ProxyGroupMembership_Serialize as ProxyGroupMembership,
  ProxyGroupMode,
} from "../../generated/bindings";
import { useFormatters, useT } from "../../i18n";
import type { ProxyGroupMemberCompatibility } from "../../lib/bridge";
import { bridge } from "../../lib/bridge-provider";
import { profileAddress, uid } from "../../lib/profile-utils";
import { errorMessage } from "../../store/errors";
import { useAppStore } from "../../store/useAppStore";
import { ProfilePickerSheet } from "./ProfilePicker";
import { ProxyGroupResolutionNotice } from "./ProxyGroupResolutionNotice";

type DraftMember = ProxyGroupMember | { profileId: string };

export function ProxyGroupEditor({
  open,
  group,
  onClose,
  onClone,
}: {
  open: boolean;
  group: ProxyGroup | null;
  onClose: () => void;
  onClone?: (group: ProxyGroup) => void;
}) {
  const t = useT();
  const { formatList } = useFormatters();
  const profiles = useAppStore((s) => s.profiles);
  const groups = useAppStore((s) => s.groups);
  const subscriptions = useAppStore((s) => s.subscriptions);
  const settings = useAppStore((s) => s.settings);
  const addProxyGroup = useAppStore((s) => s.addProxyGroup);
  const updateProxyGroup = useAppStore((s) => s.updateProxyGroup);

  const isNew = !group;
  const isSubOrigin = group?.origin.kind === "subscription";

  const [name, setName] = useState(group?.name ?? "");
  const [nameEdited, setNameEdited] = useState(Boolean(group?.name.trim()));
  const [engine, setEngine] = useState<CoreEngine>(group?.engine ?? "xray");
  const [mode, setMode] = useState<ProxyGroupMode>(group?.mode ?? "manual");

  const [membershipKind, setMembershipKind] = useState<"explicit" | "folder" | "subscription">(
    group?.membership?.kind ?? "explicit",
  );

  const [folderId, setFolderId] = useState<string>(
    group?.membership?.kind === "folder" ? group.membership.folderId : (groups[0]?.id ?? ""),
  );

  const [subId, setSubId] = useState<string>(
    group?.membership?.kind === "subscription"
      ? group.membership.subId
      : (subscriptions[0]?.id ?? ""),
  );

  const [filterText, setFilterText] = useState<string>(
    group?.membership?.kind === "folder" || group?.membership?.kind === "subscription"
      ? (group.membership.filter ?? "")
      : "",
  );

  const [members, setMembers] = useState<DraftMember[]>(group?.members ?? []);
  const [pickingMember, setPickingMember] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const [checked, setChecked] = useState<{
    engine: CoreEngine;
    profiles: Profile[];
    results: ProxyGroupMemberCompatibility[] | null;
  } | null>(null);
  const profileIds = useMemo(() => new Set(profiles.map((p) => p.meta.id)), [profiles]);

  useEffect(() => {
    let cancelled = false;
    bridge.validateProxyGroupMembers(engine, profiles).then(
      (res) => {
        if (!cancelled) setChecked({ engine, profiles, results: res });
      },
      () => {
        if (!cancelled) setChecked({ engine, profiles, results: null });
      },
    );
    return () => {
      cancelled = true;
    };
  }, [engine, profiles]);

  const dynamicMembership = useMemo<ProxyGroupMembership>(
    () =>
      membershipKind === "folder"
        ? { kind: "folder", folderId, filter: filterText.trim() || null }
        : { kind: "subscription", subId, filter: filterText.trim() || null },
    [membershipKind, folderId, subId, filterText],
  );
  const dynamicGroup = useMemo<ProxyGroup>(
    () => ({
      id: group?.id ?? "draft",
      name,
      engine,
      origin: group?.origin ?? { kind: "user" },
      mode,
      membership: dynamicMembership,
      members: group?.members ?? [],
      selectedMemberKey: group?.selectedMemberKey ?? null,
      singboxOptions: group?.singboxOptions ?? null,
    }),
    [group, name, engine, mode, dynamicMembership],
  );
  const resolutionInput = useMemo(
    () => ({ group: dynamicGroup, profiles, limit: settings.groupMemberLimit, membershipKind }),
    [dynamicGroup, profiles, settings.groupMemberLimit, membershipKind],
  );
  const [resolution, setResolution] = useState<{
    input: typeof resolutionInput;
    value: Awaited<ReturnType<typeof bridge.resolveProxyGroupMembers>> | null;
  } | null>(null);

  useEffect(() => {
    if (resolutionInput.membershipKind === "explicit") {
      setResolution(null);
      return;
    }
    let active = true;
    bridge.resolveProxyGroupMembers(resolutionInput.group).then(
      (result) => {
        if (active) setResolution({ input: resolutionInput, value: result });
      },
      () => {
        if (active) setResolution({ input: resolutionInput, value: null });
      },
    );
    return () => {
      active = false;
    };
  }, [resolutionInput]);

  const currentResolution = resolution?.input === resolutionInput ? resolution : null;
  const validation = checked?.engine === engine && checked.profiles === profiles ? checked : null;
  const validationHint = validation ? t("proxyGroups.editor.validationFailed") : t("app.loading");
  const blockedMap = useMemo(() => {
    const map = new Map<string, string>();
    const compatMap = new Map(validation?.results?.map((c) => [c.profileId, c]));

    for (const p of profiles) {
      if (members.some((m) => m.profileId === p.meta.id)) {
        map.set(p.meta.id, t("proxyGroups.editor.alreadyAdded"));
      } else {
        const comp = compatMap.get(p.meta.id);
        if (!comp) {
          map.set(p.meta.id, validationHint);
        } else if (!comp.compatible) {
          map.set(
            p.meta.id,
            comp.reason === "forcedCoreMismatch"
              ? t("proxyGroups.editor.forcedCoreMismatch", { engine })
              : comp.reason === "customMultiOutbound"
                ? t("proxyGroups.editor.customMultiOutbound")
                : t("proxyGroups.editor.incompatible", { engine }),
          );
        }
      }
    }
    return map;
  }, [profiles, members, engine, validation, validationHint, t]);

  function addMemberFromProfile(profileId: string) {
    if (blockedMap.has(profileId)) return;
    setMembers((prev) =>
      prev.some((m) => m.profileId === profileId) ? prev : [...prev, { profileId }],
    );
  }

  function removeMember(index: number) {
    setMembers((prev) => prev.filter((_, i) => i !== index));
  }

  function moveMember(from: number, to: number) {
    if (to < 0 || to >= members.length) return;
    setMembers((prev) => {
      const copy = [...prev];
      const [item] = copy.splice(from, 1);
      copy.splice(to, 0, item);
      return copy;
    });
  }

  function fillNameFromSource(kind: "folder" | "subscription", sourceId: string) {
    if (nameEdited) return;
    const sourceName =
      kind === "folder"
        ? groups.find((item) => item.id === sourceId)?.name
        : subscriptions.find((item) => item.id === sourceId)?.remarks;
    if (sourceName?.trim()) setName(sourceName);
  }

  function changeMembershipKind(next: "explicit" | "folder" | "subscription") {
    setMembershipKind(next);
    if (next !== "explicit") {
      fillNameFromSource(next, next === "folder" ? folderId : subId);
    }
  }

  async function handleSave() {
    const trimmedName = name.trim();
    if (!trimmedName && membershipKind === "explicit") {
      setError(t("proxyGroups.editor.nameRequired"));
      return;
    }

    if (membershipKind === "explicit" && members.length === 0) {
      setError(t("proxyGroups.editor.emptyMembers"));
      return;
    }

    if (membershipKind === "folder" && !folderId) {
      setError(t("groups.picker.needName"));
      return;
    }

    if (membershipKind === "subscription" && !subId) {
      setError(t("proxyGroups.editor.needSub"));
      return;
    }

    const membership: ProxyGroupMembership =
      membershipKind === "folder"
        ? {
            kind: "folder",
            folderId,
            filter: filterText.trim() ? filterText.trim() : null,
          }
        : membershipKind === "subscription"
          ? {
              kind: "subscription",
              subId,
              filter: filterText.trim() ? filterText.trim() : null,
            }
          : { kind: "explicit" };

    setError(null);
    setSaving(true);
    try {
      let savedMembers = group?.members ?? [];
      if (membership.kind === "explicit") {
        const results = await bridge.validateProxyGroupMembers(engine, profiles);
        const byId = new Map(results.map((result) => [result.profileId, result]));
        const rejected = members.filter((member) => {
          const id = member.profileId;
          if ("key" in member && (!id || !profileIds.has(id))) return false;
          const result = id ? byId.get(id) : undefined;
          return (
            !result?.compatible || (!("key" in member) && (!result.memberKey || !result.identity))
          );
        });
        if (rejected.length > 0) {
          const names = rejected.map((member) => {
            const profile = profiles.find((p) => p.meta.id === member.profileId);
            return (
              profile?.meta.remarks ||
              ("key" in member ? member.identity.remarks || member.key : member.profileId)
            );
          });
          setError(
            t("proxyGroups.editor.incompatibleMembersError", { engine, names: formatList(names) }),
          );
          return;
        }
        savedMembers = members.flatMap((member) => {
          if ("key" in member) return [member];
          const result = byId.get(member.profileId);
          return result?.memberKey && result.identity
            ? [{ key: result.memberKey, identity: result.identity, profileId: member.profileId }]
            : [];
        });
      }

      const canonical = useAppStore.getState().proxyGroups.find((g) => g.id === group?.id);
      const selected = (canonical ?? group)?.selectedMemberKey;
      const draft: ProxyGroup_Serialize = {
        id: group?.id ?? `pg-${uid()}`,
        name: trimmedName,
        engine,
        origin: group?.origin ?? { kind: "user" },
        mode,
        membership,
        members: savedMembers,
        selectedMemberKey: mode === "manual" ? (selected ?? null) : null,
        singboxOptions: group?.singboxOptions ?? null,
      };
      await (isNew ? addProxyGroup(draft) : updateProxyGroup(draft));
      const saved = useAppStore.getState().proxyGroups.find((g) => g.id === draft.id);
      const source = saved?.membership;
      if (
        !saved ||
        (trimmedName ? saved.name !== trimmedName : saved.name.trim().length === 0) ||
        saved.engine !== draft.engine ||
        saved.mode !== draft.mode ||
        (source?.kind ?? "explicit") !== membership.kind ||
        (membership.kind === "folder" &&
          (source?.folderId !== membership.folderId ||
            (source.filter ?? null) !== membership.filter)) ||
        (membership.kind === "subscription" &&
          (source?.subId !== membership.subId || (source.filter ?? null) !== membership.filter)) ||
        (membership.kind === "explicit" &&
          (saved.members.length !== savedMembers.length ||
            saved.members.some((m, i) => m.key !== savedMembers[i]?.key)))
      ) {
        setError(t("overview.failed"));
        return;
      }
      onClose();
    } catch (e: unknown) {
      setError(errorMessage(e));
    } finally {
      setSaving(false);
    }
  }

  return (
    <Sheet
      open={open}
      title={isNew ? t("proxyGroups.editor.newTitle") : t("proxyGroups.editor.editTitle")}
      onClose={onClose}
      headRight={
        !isSubOrigin && (
          <Btn variant="filled" sm icon="check" disabled={saving} onClick={() => void handleSave()}>
            {t("proxyGroups.editor.save")}
          </Btn>
        )
      }
    >
      <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
        {/* Provider-origin read-only banner */}
        {isSubOrigin && (
          <div
            style={{
              padding: "12px",
              borderRadius: 8,
              background: "var(--sc-lowest)",
              border: "1px solid oklch(1 0 0 / 0.08)",
              display: "flex",
              flexDirection: "column",
              gap: 10,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13 }}>
              <Icon name="lock" style={{ color: "var(--warn)" }} />
              <span>{t("proxyGroups.editor.readOnlyNotice")}</span>
            </div>
            {onClone && group && (
              <Btn
                variant="tonal"
                icon="content_copy"
                onClick={() => {
                  onClone(group);
                  onClose();
                }}
              >
                {t("proxyGroups.sheet.cloneToEdit")}
              </Btn>
            )}
          </div>
        )}

        {/* Structural change warning on edit */}
        {!isNew && !isSubOrigin && (
          <div
            style={{
              padding: "8px 12px",
              borderRadius: 8,
              background: "var(--warn-container)",
              color: "var(--on-warn-container)",
              fontSize: 12.5,
              display: "flex",
              alignItems: "center",
              gap: 8,
            }}
          >
            <Icon name="warning" style={{ fontSize: 18, flex: "0 0 auto" }} />
            <span>{t("proxyGroups.editor.restartWarning")}</span>
          </div>
        )}

        {error && (
          <div
            style={{
              padding: "8px 12px",
              borderRadius: 8,
              background: "var(--error-container)",
              color: "var(--on-error-container)",
              fontSize: 12.5,
            }}
          >
            {error}
          </div>
        )}

        {/* Name field */}
        <Field
          label={t("proxyGroups.editor.name")}
          hint={isSubOrigin ? undefined : t("proxyGroups.editor.nameHint")}
          value={name}
          readOnly={isSubOrigin}
          onChange={(v) => {
            setName(v);
            setNameEdited(Boolean(v.trim()));
            setError(null);
          }}
          mono={false}
        />

        {/* Engine selector */}
        <div>
          <div className="field-label">{t("proxyGroups.editor.engine")}</div>
          <Segmented
            ariaLabel={t("proxyGroups.editor.engine")}
            value={engine}
            disabled={isSubOrigin}
            onChange={(v) => setEngine(v as CoreEngine)}
            options={[
              { value: "xray", label: "Xray" },
              { value: "sing-box", label: "sing-box" },
            ]}
          />
        </div>

        {/* Mode selector */}
        <div>
          <div className="field-label">{t("proxyGroups.editor.mode")}</div>
          <Segmented
            ariaLabel={t("proxyGroups.editor.mode")}
            value={mode}
            disabled={isSubOrigin}
            onChange={(v) => setMode(v as ProxyGroupMode)}
            options={[
              { value: "manual", label: t("proxyGroups.mode.manual") },
              { value: "autoLatency", label: t("proxyGroups.mode.auto") },
            ]}
          />
          <div className="hint" style={{ marginTop: 4 }}>
            {mode === "manual"
              ? t("proxyGroups.editor.mode.manualSub")
              : t("proxyGroups.editor.mode.autoSub")}
          </div>
        </div>

        {/* Membership source selector */}
        <div>
          <div className="field-label">{t("proxyGroups.editor.membership")}</div>
          <Segmented
            ariaLabel={t("proxyGroups.editor.membership")}
            value={membershipKind}
            disabled={isSubOrigin}
            onChange={(v) => changeMembershipKind(v as "explicit" | "folder" | "subscription")}
            options={[
              { value: "explicit", label: t("proxyGroups.editor.membership.explicit") },
              { value: "folder", label: t("proxyGroups.editor.membership.folder") },
              { value: "subscription", label: t("proxyGroups.editor.membership.subscription") },
            ]}
          />
        </div>

        {/* Membership content: Explicit */}
        {membershipKind === "explicit" && (
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
              <div className="field-label">
                {t("proxyGroups.editor.members")} ({members.length})
              </div>
              {!isSubOrigin && (
                <Btn
                  variant="tonal"
                  sm
                  icon="add"
                  disabled={!validation?.results}
                  onClick={() => setPickingMember(true)}
                >
                  {t("proxyGroups.editor.addMember")}
                </Btn>
              )}
            </div>

            {!isSubOrigin && !validation?.results && (
              <div className="hint" role="status">
                {validationHint}
              </div>
            )}
            {members.length === 0 ? (
              <div className="hint">{t("proxyGroups.editor.emptyMembers")}</div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                {members.map((member, idx) => {
                  const profile = profiles.find((p) => p.meta.id === member.profileId);
                  const identity = "key" in member ? member.identity : undefined;
                  const key = "key" in member ? member.key : member.profileId;
                  const label = profile?.meta.remarks || identity?.remarks || key;
                  return (
                    <ListRow
                      key={key}
                      icon="dns"
                      title={label}
                      sub={`${profile?.protocol ?? identity?.protocol} · ${(profile ? profileAddress(profile) : identity?.address) || "—"}`}
                      right={
                        !isSubOrigin ? (
                          <div style={{ display: "flex", alignItems: "center", gap: 2 }}>
                            <IconBtn
                              name="arrow_upward"
                              sm
                              title={t("proxyGroups.editor.moveMemberUp", { name: label })}
                              disabled={idx === 0}
                              onClick={() => moveMember(idx, idx - 1)}
                            />
                            <IconBtn
                              name="arrow_downward"
                              sm
                              title={t("proxyGroups.editor.moveMemberDown", { name: label })}
                              disabled={idx === members.length - 1}
                              onClick={() => moveMember(idx, idx + 1)}
                            />
                            <IconBtn
                              name="close"
                              sm
                              title={t("proxyGroups.editor.removeMember", { name: label })}
                              onClick={() => removeMember(idx)}
                            />
                          </div>
                        ) : undefined
                      }
                    />
                  );
                })}
              </div>
            )}

            {/* Member picker sheet */}
            {pickingMember && validation?.results && (
              <ProfilePickerSheet
                title={t("proxyGroups.editor.addMember")}
                value=""
                only={profileIds}
                blocked={blockedMap}
                onPick={(_, target) => {
                  if (target.kind === "profile") addMemberFromProfile(target.id);
                }}
                onClose={() => setPickingMember(false)}
              />
            )}
          </div>
        )}

        {membershipKind !== "explicit" &&
          (currentResolution ? (
            <ProxyGroupResolutionNotice
              resolution={currentResolution.value}
              profiles={profiles}
              engine={engine}
              limit={Math.max(2, settings.groupMemberLimit ?? 256)}
            />
          ) : (
            <div className="hint" role="status">
              {t("app.loading")}
            </div>
          ))}

        {/* Membership content: Folder */}
        {membershipKind === "folder" && (
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <div>
              <div className="field-label">{t("proxyGroups.editor.membership.folder")}</div>
              <GroupPicker
                value={{ id: folderId }}
                groups={groups}
                onChange={(g) => {
                  if ("id" in g) {
                    setFolderId(g.id);
                    fillNameFromSource("folder", g.id);
                  }
                }}
              />
            </div>
            <Field
              label={t("proxyGroups.editor.membership.filter")}
              hint={t("proxyGroups.editor.membership.filterHint")}
              value={filterText}
              readOnly={isSubOrigin}
              onChange={setFilterText}
              mono={false}
            />
          </div>
        )}

        {/* Membership content: Subscription */}
        {membershipKind === "subscription" && (
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <div>
              <div className="field-label">{t("proxyGroups.editor.membership.subscription")}</div>
              <select
                className="select"
                value={subId}
                disabled={isSubOrigin}
                onChange={(e) => {
                  setSubId(e.target.value);
                  fillNameFromSource("subscription", e.target.value);
                }}
                style={{ width: "100%", padding: "10px 12px", borderRadius: 8 }}
              >
                {subscriptions.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.remarks || s.url}
                  </option>
                ))}
              </select>
            </div>
            <Field
              label={t("proxyGroups.editor.membership.filter")}
              hint={t("proxyGroups.editor.membership.filterHint")}
              value={filterText}
              readOnly={isSubOrigin}
              onChange={setFilterText}
              mono={false}
            />
          </div>
        )}
      </div>
    </Sheet>
  );
}
