// ============================================================
// ProxyGroupsSheet.tsx
// The proxy-group manager, shown inline on the Profiles screen: the group
// list (provider-owned groups marked as such), a detail view with
// desired/effective member, core health and live Manual switching, and the
// entry points to the editor and clone-as-editable. Switching waits for the
// running core's verified member — the detail never paints a switch as
// landed early.
// ============================================================

import { useEffect, useRef, useState } from "react";
import {
  BesideSheet,
  Btn,
  Chip,
  EmojiLead,
  EmptyHint,
  EmptyState,
  EngineTag,
  Field,
  Icon,
  ListRow,
  Ping,
  RowActions,
  SectionLabel,
  Sheet,
} from "../../components";
import { useFormatters, useT } from "../../i18n";
import type { ProxyGroup } from "../../lib/bridge";
import { bridge } from "../../lib/bridge-provider";
import { fuzzyFilterSort } from "../../lib/fuzzy";
import { useAppStore } from "../../store/useAppStore";
import { useProfileLabels } from "../profiles/labels";
import { compareByNamePing } from "../profiles/order";
import type { SortMode } from "../profiles/types";
import { confirmDeleteProxyGroup } from "./deleteGroup";
import { useProxyGroupPings } from "./groupPings";
import { useAppStateSnapshot, useResolvedProxyGroupMembers } from "./hooks";
import { displayMembers, isSubscriptionSourced, runtimeMismatch } from "./labels";
import { arrangeProxyGroups } from "./listOrder";
import { ProxyGroupActionsSheet } from "./ProxyGroupActionsSheet";
import { ProxyGroupEditorSheet } from "./ProxyGroupEditorSheet";
import { ProxyGroupMemberRow } from "./ProxyGroupMemberRow";

/**
 * The proxy-group list with its detail, editor and clone sheets. Shown
 * inline as its own section of the Profiles screen; creating a group is
 * the screen's contextual "+" button, signalled here by `createSignal`
 * (bumped per press, so repeated presses reopen the editor). Validation
 * runs only while `active` (the section is showing), never behind the
 * ordinary profile groups.
 */
export function ProxyGroupsManager({
  createSignal = 0,
  onCreateConsumed,
  onSheetOpenChange,
  active = true,
  query = "",
  sort = "name",
}: {
  /** A pending "+" request (see createSignal.ts), or 0 for none. */
  createSignal?: number;
  /** Reports whether any manager sheet (detail, editor, clone) is open,
   *  so section navigation behind it can be blocked instead of silently
   *  discarding an unsaved draft on unmount. */
  onSheetOpenChange?: (open: boolean) => void;
  /** Acknowledges the signal the editor was opened for; the parent then
   *  stops presenting it as pending, so a remount cannot reopen it. */
  onCreateConsumed?: (signal: number) => void;
  active?: boolean;
  /** The shared toolbar's search text, applied to the group list. */
  query?: string;
  /** The shared toolbar's sort, view-only here (never saved group order). */
  sort?: SortMode;
}) {
  const t = useT();
  const groups = useAppStore((s) => s.proxyGroups) ?? [];
  const activeTarget = useAppStore((s) => s.activeTarget);
  const snapshot = useAppStateSnapshot();
  const groupPing = useProxyGroupPings(groups);
  // Search ranks by relevance like the profile list; without a query the
  // chosen sort applies and the saved order is never touched.
  const shownGroups = arrangeProxyGroups(groups, query, sort, groupPing);

  const [detailId, setDetailId] = useState<string | null>(null);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [actionsGroupId, setActionsGroupId] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [cloneGroup, setCloneGroup] = useState<ProxyGroup | null>(null);
  const [validationErrors, setValidationErrors] = useState<string[]>([]);
  // A background refresh can remove the group a detail/editor sheet is
  // showing: the sheet renders nothing then, so its target must clear —
  // otherwise the reported open flag (and disabled navigation) outlives
  // the sheet that no longer exists.
  useEffect(() => {
    if (detailId != null && !groups.some((g) => g.id === detailId)) {
      setDetailId(null);
    }
    if (editingId != null && !groups.some((g) => g.id === editingId)) {
      setEditingId(null);
    }
    if (actionsGroupId != null && !groups.some((g) => g.id === actionsGroupId)) {
      setActionsGroupId(null);
    }
  }, [detailId, editingId, actionsGroupId, groups]);
  useEffect(() => {
    onSheetOpenChange?.(
      detailId != null ||
        editingId != null ||
        actionsGroupId != null ||
        creating ||
        cloneGroup != null,
    );
  }, [detailId, editingId, actionsGroupId, creating, cloneGroup, onSheetOpenChange]);

  // Broken references (a deleted folder source, a missing member profile)
  // are the domain's to word; the list shows them verbatim rather than
  // letting a group look healthy until it is started. The snapshot identity
  // is stable until a slice changes, so this runs once per real change.
  useEffect(() => {
    if (!active) return;
    let alive = true;
    bridge
      .validateProxyGroups(snapshot)
      .then((errs) => alive && setValidationErrors(errs))
      .catch(() => alive && setValidationErrors([]));
    return () => {
      alive = false;
    };
  }, [active, snapshot]);

  // Open the editor once per pending signal, then acknowledge it so the
  // parent stops presenting it — a remount after cancel/save must not
  // reopen the editor without a fresh "+".
  const handledCreateSignal = useRef(0);
  useEffect(() => {
    if (createSignal > 0 && createSignal !== handledCreateSignal.current) {
      handledCreateSignal.current = createSignal;
      setCreating(true);
      onCreateConsumed?.(createSignal);
    }
  }, [createSignal, onCreateConsumed]);

  const actionsGroup = actionsGroupId
    ? (groups.find((g) => g.id === actionsGroupId) ?? null)
    : null;

  const renderRow = (group: ProxyGroup) => {
    const ping = groupPing(group.id);
    const isActive = activeTarget?.kind === "proxyGroup" && activeTarget.id === group.id;
    const providerOwned = group.origin.kind === "subscription";
    return (
      <ListRow
        key={group.id}
        icon="hub"
        onClick={() => setDetailId(group.id)}
        ariaLabel={t("proxyGroups.list.open", { name: group.name })}
        title={<EmojiLead text={group.name} />}
        sub={
          <>
            {t(group.mode === "manual" ? "proxyGroups.mode.manual" : "proxyGroups.mode.autoShort")}
            {" · "}
            {t(
              group.membership.kind === "explicit"
                ? "proxyGroups.membership.explicit"
                : group.membership.kind === "folder"
                  ? "proxyGroups.membership.folder"
                  : "proxyGroups.membership.subscription",
            )}
            {group.membership.kind === "explicit" &&
              ` · ${t("proxyGroups.list.members", { count: group.members.length })}`}
            {providerOwned && ` · ${t("proxyGroups.origin.provider")}`}
          </>
        }
        right={
          <>
            {ping != null && (
              <span title={t("proxyGroups.list.bestPing")} style={{ marginInlineEnd: 6 }}>
                <Ping value={ping} />
              </span>
            )}
            <EngineTag engine={group.engine} />
            {isActive && (
              <span
                className="lr-lock"
                role="img"
                title={t("proxyGroups.list.active")}
                aria-label={t("proxyGroups.list.active")}
              >
                <Icon name="check_circle" />
              </span>
            )}
            <RowActions
              onEdit={() => setEditingId(group.id)}
              onMore={() => setActionsGroupId(group.id)}
              editLabel={t("profiles.row.edit")}
              moreLabel={t("profiles.row.more")}
            />
          </>
        }
      />
    );
  };

  return (
    <>
      {groups.length > 0 && (
        <div className="hint" style={{ marginBottom: 10 }}>
          {t("proxyGroups.list.hint")}
        </div>
      )}
      {validationErrors.map((err) => (
        <div key={err} className="hint warn" style={{ marginBottom: 6 }}>
          <Icon name="warning" /> {err}
        </div>
      ))}
      {shownGroups.map(renderRow)}
      {groups.length > 0 && shownGroups.length === 0 && (
        <EmptyHint icon="search_off" text={t("proxyGroups.list.noResults")} />
      )}
      {groups.length === 0 && (
        <EmptyState
          icon="hub"
          title={t("proxyGroups.list.empty")}
          body={t("proxyGroups.list.emptyBody")}
        />
      )}
      {detailId && (
        <BesideSheet>
          <ProxyGroupDetailSheet
            groupId={detailId}
            onClose={() => setDetailId(null)}
            onEdit={(id) => setEditingId(id)}
            onClone={(group) => setCloneGroup(group)}
            onDeleted={() => setDetailId(null)}
          />
        </BesideSheet>
      )}
      {(creating || editingId) && (
        <BesideSheet>
          <ProxyGroupEditorSheet
            groupId={editingId}
            onClose={() => {
              setCreating(false);
              setEditingId(null);
            }}
            onCloneAsEditable={(group) => setCloneGroup(group)}
          />
        </BesideSheet>
      )}
      {cloneGroup && (
        <BesideSheet>
          <CloneProxyGroupSheet
            group={cloneGroup}
            onClose={() => setCloneGroup(null)}
            onCloned={() => {
              setCloneGroup(null);
              setEditingId(null);
            }}
          />
        </BesideSheet>
      )}
      {actionsGroup && (
        <ProxyGroupActionsSheet
          key={actionsGroup.id}
          group={actionsGroup}
          onClose={() => setActionsGroupId(null)}
          onEdit={(group) => {
            setActionsGroupId(null);
            setEditingId(group.id);
          }}
          onClone={(group) => {
            setActionsGroupId(null);
            setCloneGroup(group);
          }}
          onDeleted={() => {
            setActionsGroupId(null);
            setDetailId(null);
          }}
        />
      )}
    </>
  );
}

function ProxyGroupDetailSheet({
  groupId,
  onClose,
  onEdit,
  onClone,
  onDeleted,
}: {
  groupId: string;
  onClose: () => void;
  onEdit: (id: string) => void;
  onClone: (group: ProxyGroup) => void;
  onDeleted: () => void;
}) {
  const t = useT();
  const { formatList } = useFormatters();
  const group = useAppStore((s) => (s.proxyGroups ?? []).find((g) => g.id === groupId));
  const activeTarget = useAppStore((s) => s.activeTarget);
  const runtime = useAppStore((s) => s.service.proxyGroups?.find((g) => g.groupId === groupId));
  const setActiveTarget = useAppStore((s) => s.setActiveTarget);
  const switchProxyGroupMember = useAppStore((s) => s.switchProxyGroupMember);
  const testResults = useAppStore((s) => s.testResults);
  const labels = useProfileLabels();
  const snapshot = useAppStateSnapshot();

  const [switchingKey, setSwitchingKey] = useState<string | null>(null);
  // View-only member controls: they filter and order the rows on screen,
  // never the saved member list the group runs with.
  const [memberQuery, setMemberQuery] = useState("");
  const [memberSort, setMemberSort] = useState<SortMode>("name");

  const { resolved, error: resolveError } = useResolvedProxyGroupMembers(snapshot, groupId);

  if (!group) return null;
  const providerOwned = group.origin.kind === "subscription";
  const isActive = activeTarget?.kind === "proxyGroup" && activeTarget.id === groupId;
  const members = displayMembers(
    resolved?.members ?? null,
    group.members,
    isSubscriptionSourced(group),
  );
  const memberName = (key: string | null) => {
    if (!key) return t("proxyGroups.detail.unknownMember");
    const member = members.find((m) => m.key === key);
    return (
      (member?.profileId ? labels.get(member.profileId)?.name : undefined) ??
      member?.identity.remarks ??
      t("proxyGroups.detail.unknownMember")
    );
  };
  // The same name and ping a member row shows, so the sort ranks what is
  // on screen: the profile's last test result, never the core's health.
  const shownMembers = (() => {
    const rows = members.map((member) => ({
      member,
      name:
        (member.profileId ? labels.get(member.profileId)?.name : undefined) ??
        member.identity.remarks ??
        t("profiles.label.deleted"),
      ping: member.profileId ? (testResults[member.profileId]?.ping ?? null) : null,
    }));
    if (memberQuery.trim()) {
      return fuzzyFilterSort(
        rows,
        memberQuery,
        (row) => `${row.name} ${row.member.identity.address ?? ""}`,
      );
    }
    return rows.sort((left, right) => compareByNamePing(left, right, memberSort));
  })();

  const switchTo = async (memberKey: string) => {
    setSwitchingKey(memberKey);
    try {
      await switchProxyGroupMember(groupId, memberKey);
    } finally {
      setSwitchingKey(null);
    }
  };

  const askDelete = async () => {
    if (await confirmDeleteProxyGroup(group, t)) onDeleted();
  };

  return (
    <Sheet open title={group.name} onClose={onClose}>
      <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
        <EngineTag engine={group.engine} />
        <span className="hint" style={{ margin: 0 }}>
          {t(group.mode === "manual" ? "proxyGroups.mode.manual" : "proxyGroups.mode.auto")}
          {" · "}
          {providerOwned ? t("proxyGroups.origin.provider") : t("proxyGroups.origin.user")}
        </span>
        {isActive && (
          <span className="member-marker effective">{t("proxyGroups.list.active")}</span>
        )}
      </div>

      {/* Runtime presentation follows the mode the core launched with; a
          saved mode edit only applies at restart. */}
      {runtime && (
        <div style={{ marginTop: 12 }}>
          <SectionLabel>{t("proxyGroups.detail.runtime")}</SectionLabel>
          {runtime.mode === "manual" ? (
            <div className="hint" style={{ marginBottom: 4 }}>
              {t("proxyGroups.detail.desiredEffective", {
                desired: memberName(runtime.desiredMemberKey),
                effective: runtime.effectiveKnown
                  ? memberName(runtime.effectiveMemberKey)
                  : t("proxyGroups.detail.unknownMember"),
              })}
            </div>
          ) : (
            <div className="hint" style={{ marginBottom: 4 }}>
              {t("proxyGroups.detail.effectiveOnly", {
                effective: memberName(runtime.effectiveMemberKey),
              })}
            </div>
          )}
          {runtimeMismatch(runtime) && (
            <div className="hint warn" style={{ marginBottom: 4 }}>
              <Icon name="warning" />{" "}
              {runtime.error
                ? t("proxyGroups.member.switchFailed", { error: runtime.error })
                : t("proxyGroups.detail.mismatch")}
            </div>
          )}
          {runtime.healthError && (
            <div className="hint warn" style={{ marginBottom: 4 }}>
              <Icon name="warning" />{" "}
              {t("proxyGroups.detail.healthFailed", { error: runtime.healthError })}
            </div>
          )}
          {runtime.stale && (
            <div className="hint warn" style={{ marginBottom: 4 }}>
              {t("proxyGroups.detail.stale")}
            </div>
          )}
        </div>
      )}
      {!runtime && group.mode === "manual" && (
        <div className="hint" style={{ marginTop: 12 }}>
          {t("proxyGroups.detail.notRunning")}
        </div>
      )}
      {providerOwned && (
        <div className="hint" style={{ marginTop: 12 }}>
          {t("proxyGroups.editor.providerHint")}
        </div>
      )}

      <SectionLabel>{t("proxyGroups.detail.members")}</SectionLabel>
      {members.length > 0 && (
        <div
          style={{
            display: "flex",
            alignItems: "center",
            gap: 8,
            flexWrap: "wrap",
            marginBottom: 8,
          }}
        >
          <input
            className="input"
            value={memberQuery}
            onChange={(e) => setMemberQuery(e.target.value)}
            placeholder={t("profiles.searchPlaceholder")}
            aria-label={t("profiles.search")}
            style={{
              flex: 1,
              minWidth: 140,
              padding: "8px 12px",
              fontFamily: "var(--font-ui)",
            }}
          />
          <Chip active={memberSort === "name"} onClick={() => setMemberSort("name")}>
            {t("profiles.sortName")}
          </Chip>
          <Chip active={memberSort === "ping"} onClick={() => setMemberSort("ping")}>
            {t("profiles.sortPing")}
          </Chip>
        </div>
      )}
      {resolveError && (
        <div className="hint warn" style={{ marginBottom: 6 }}>
          {resolveError}
        </div>
      )}
      {resolved?.truncated && (
        <div className="hint warn" style={{ marginBottom: 6 }}>
          {t("proxyGroups.editor.truncated")}
        </div>
      )}
      {members.length === 0 && <div className="hint">{t("proxyGroups.editor.noMembers")}</div>}
      {members.length > 0 && shownMembers.length === 0 && (
        <EmptyHint icon="search_off" text={t("profiles.noResults")} />
      )}
      {shownMembers.map(({ member }) => (
        <ProxyGroupMemberRow
          key={member.key}
          member={member}
          runtime={runtime}
          switching={switchingKey != null}
          onSwitch={
            runtime && group.mode === "manual" && runtime.mode === "manual"
              ? () => void switchTo(member.key)
              : undefined
          }
        />
      ))}
      {resolved && resolved.excluded.length > 0 && (
        <div className="hint warn" style={{ marginTop: 8 }}>
          {t("proxyGroups.detail.excluded", {
            names: formatList(
              resolved.excluded.map(
                (e) =>
                  snapshot.profiles.find((p) => p.meta.id === e.profileId)?.meta.remarks ??
                  e.profileId,
              ),
            ),
          })}
        </div>
      )}

      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 16 }}>
        {!isActive && (
          <Btn
            variant="filled"
            icon="play_arrow"
            onClick={() => void setActiveTarget({ kind: "proxyGroup", id: groupId })}
          >
            {t("proxyGroups.list.use")}
          </Btn>
        )}
        <Btn variant="tonal" icon="edit" onClick={() => onEdit(groupId)}>
          {providerOwned ? t("proxyGroups.detail.view") : t("proxyGroups.detail.edit")}
        </Btn>
        <Btn variant="tonal" icon="content_copy" onClick={() => onClone(group)}>
          {t("proxyGroups.detail.clone")}
        </Btn>
        {!providerOwned && (
          <Btn variant="error" icon="delete" onClick={() => void askDelete()}>
            {t("proxyGroups.detail.delete")}
          </Btn>
        )}
      </div>
    </Sheet>
  );
}

function CloneProxyGroupSheet({
  group,
  onClose,
  onCloned,
}: {
  group: ProxyGroup;
  onClose: () => void;
  onCloned: () => void;
}) {
  const t = useT();
  const cloneProxyGroup = useAppStore((s) => s.cloneProxyGroup);
  const [name, setName] = useState(() => `${group.name} (${t("proxyGroups.clone.copySuffix")})`);
  const save = () => {
    const trimmed = name.trim();
    if (!trimmed) return;
    void cloneProxyGroup(group.id, trimmed).then(onCloned, () => {});
  };
  return (
    <Sheet
      open
      title={t("proxyGroups.clone.title")}
      onClose={onClose}
      headRight={
        <Btn variant="filled" sm icon="check" onClick={save} disabled={!name.trim()}>
          {t("proxyGroups.clone.action")}
        </Btn>
      }
    >
      <div className="hint" style={{ marginBottom: 10 }}>
        {t("proxyGroups.clone.hint")}
      </div>
      <Field label={t("proxyGroups.editor.name")} value={name} onChange={setName} mono={false} />
    </Sheet>
  );
}
