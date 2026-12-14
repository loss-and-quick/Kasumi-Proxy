// ============================================================
// ProxyGroupsSheet.tsx
// The proxy-group manager: the group list (reorderable, provider-owned
// groups marked as such), a detail view with desired/effective member,
// core health and live Manual switching, and the entry points to the
// editor and clone-as-editable. Switching waits for the running core's
// verified member — the detail never paints a switch as landed early.
// ============================================================

import { closestCenter, DndContext, type DragEndEvent } from "@dnd-kit/core";
import { SortableContext, verticalListSortingStrategy } from "@dnd-kit/sortable";
import { useEffect, useState } from "react";
import {
  Btn,
  confirm,
  EngineTag,
  Field,
  Icon,
  IconBtn,
  SectionLabel,
  Sheet,
  Sortable,
  type SortableBindings,
  useSortableSensors,
} from "../../components";
import { useFormatters, useT } from "../../i18n";
import type { ProxyGroup } from "../../lib/bridge";
import { bridge } from "../../lib/bridge-provider";
import { useAppStore } from "../../store/useAppStore";
import { useAppStateSnapshot, useResolvedProxyGroupMembers } from "./hooks";
import { proxyGroupReferences, runtimeMismatch } from "./labels";
import { ProxyGroupEditorSheet } from "./ProxyGroupEditorSheet";
import { ProxyGroupMemberRow } from "./ProxyGroupMemberRow";

export function ProxyGroupsSheet({ open, onClose }: { open: boolean; onClose: () => void }) {
  const t = useT();
  const groups = useAppStore((s) => s.proxyGroups) ?? [];
  const activeTarget = useAppStore((s) => s.activeTarget);
  const setActiveTarget = useAppStore((s) => s.setActiveTarget);
  const reorderProxyGroups = useAppStore((s) => s.reorderProxyGroups);
  const snapshot = useAppStateSnapshot();
  const sensors = useSortableSensors();

  const [detailId, setDetailId] = useState<string | null>(null);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [cloneGroup, setCloneGroup] = useState<ProxyGroup | null>(null);
  const [validationErrors, setValidationErrors] = useState<string[]>([]);

  // Broken references (a deleted folder source, a missing member profile)
  // are the domain's to word; the list shows them verbatim rather than
  // letting a group look healthy until it is started.
  const {
    profiles: snapProfiles,
    groups: snapGroups,
    subscriptions: snapSubs,
    ruleBlocks: snapBlocks,
    routes: snapRoutes,
    assetFiles: snapAssets,
    settings: snapSettings,
    activeId: snapActiveId,
    activeTarget: snapActiveTarget,
    proxyGroups: snapProxyGroups,
    version: snapVersion,
  } = snapshot;
  useEffect(() => {
    if (!open) return;
    let alive = true;
    bridge
      .validateProxyGroups({
        profiles: snapProfiles,
        groups: snapGroups,
        subscriptions: snapSubs,
        ruleBlocks: snapBlocks,
        routes: snapRoutes,
        assetFiles: snapAssets,
        settings: snapSettings,
        activeId: snapActiveId,
        activeTarget: snapActiveTarget,
        proxyGroups: snapProxyGroups,
        version: snapVersion,
      })
      .then((errs) => alive && setValidationErrors(errs))
      .catch(() => alive && setValidationErrors([]));
    return () => {
      alive = false;
    };
  }, [
    open,
    snapProfiles,
    snapGroups,
    snapSubs,
    snapBlocks,
    snapRoutes,
    snapAssets,
    snapSettings,
    snapActiveId,
    snapActiveTarget,
    snapProxyGroups,
    snapVersion,
  ]);

  const onDragEnd = ({ active, over }: DragEndEvent) => {
    if (!over || active.id === over.id) return;
    const from = groups.findIndex((g) => g.id === active.id);
    const to = groups.findIndex((g) => g.id === over.id);
    if (from < 0 || to < 0) return;
    void reorderProxyGroups(from, to);
  };

  const renderRow = (group: ProxyGroup, bindings?: SortableBindings) => {
    const isActive = activeTarget?.kind === "proxyGroup" && activeTarget.id === group.id;
    const providerOwned = group.origin.kind === "subscription";
    return (
      <div
        className={`list-row${bindings?.isDragging ? " dragging" : ""}`}
        ref={bindings?.setNodeRef}
        style={bindings?.style}
      >
        {bindings ? (
          <span
            className="lr-drag"
            title={t("proxyGroups.list.reorder")}
            {...bindings.attributes}
            {...bindings.listeners}
          >
            <Icon name="drag_indicator" />
          </span>
        ) : (
          <span className="lr-drag" aria-hidden="true" />
        )}
        <div className="lr-icon">
          <Icon name="hub" />
        </div>
        <button
          type="button"
          className="btn-reset lr-main"
          style={{ textAlign: "left" }}
          onClick={() => setDetailId(group.id)}
          aria-label={t("proxyGroups.list.open", { name: group.name })}
        >
          <span className="lr-title" dir="auto">
            {group.name}
          </span>
          <span className="lr-sub">
            {t(group.mode === "manual" ? "proxyGroups.mode.manual" : "proxyGroups.mode.auto")}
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
          </span>
        </button>
        <EngineTag engine={group.engine} />
        {isActive ? (
          <span
            className="lr-lock"
            role="img"
            title={t("proxyGroups.list.active")}
            aria-label={t("proxyGroups.list.active")}
          >
            <Icon name="check_circle" />
          </span>
        ) : (
          <IconBtn
            name="play_arrow"
            sm
            title={t("proxyGroups.list.use")}
            aria-label={t("proxyGroups.list.use")}
            onClick={() => void setActiveTarget({ kind: "proxyGroup", id: group.id })}
          />
        )}
      </div>
    );
  };

  return (
    <Sheet open={open} title={t("proxyGroups.title")} onClose={onClose}>
      <div className="hint" style={{ marginBottom: 10 }}>
        {t("proxyGroups.list.hint")}
      </div>
      {validationErrors.map((err) => (
        <div key={err} className="hint warn" style={{ marginBottom: 6 }}>
          <Icon name="warning" /> {err}
        </div>
      ))}
      <DndContext sensors={sensors} collisionDetection={closestCenter} onDragEnd={onDragEnd}>
        <SortableContext items={groups.map((g) => g.id)} strategy={verticalListSortingStrategy}>
          {groups.map((group) => (
            <Sortable key={group.id} id={group.id}>
              {(bindings) => renderRow(group, bindings)}
            </Sortable>
          ))}
        </SortableContext>
      </DndContext>
      {groups.length === 0 && (
        <div className="hint" style={{ margin: "10px 0" }}>
          {t("proxyGroups.list.empty")}
        </div>
      )}
      <Btn variant="filled" icon="add" onClick={() => setCreating(true)} style={{ marginTop: 12 }}>
        {t("proxyGroups.list.newGroup")}
      </Btn>

      {detailId && (
        <ProxyGroupDetailSheet
          groupId={detailId}
          onClose={() => setDetailId(null)}
          onEdit={(id) => setEditingId(id)}
          onClone={(group) => setCloneGroup(group)}
          onDeleted={() => setDetailId(null)}
        />
      )}
      {(creating || editingId) && (
        <ProxyGroupEditorSheet
          groupId={editingId}
          onClose={() => {
            setCreating(false);
            setEditingId(null);
          }}
          onCloneAsEditable={(group) => setCloneGroup(group)}
        />
      )}
      {cloneGroup && (
        <CloneProxyGroupSheet
          group={cloneGroup}
          onClose={() => setCloneGroup(null)}
          onCloned={() => {
            setCloneGroup(null);
            setEditingId(null);
          }}
        />
      )}
    </Sheet>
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
  const routes = useAppStore((s) => s.routes);
  const ruleBlocks = useAppStore((s) => s.ruleBlocks);
  const runtime = useAppStore((s) => s.service.proxyGroups?.find((g) => g.groupId === groupId));
  const setActiveTarget = useAppStore((s) => s.setActiveTarget);
  const removeProxyGroup = useAppStore((s) => s.removeProxyGroup);
  const switchProxyGroupMember = useAppStore((s) => s.switchProxyGroupMember);
  const snapshot = useAppStateSnapshot();

  const [switchingKey, setSwitchingKey] = useState<string | null>(null);

  const { resolved, error: resolveError } = useResolvedProxyGroupMembers(snapshot, groupId);

  if (!group) return null;
  const providerOwned = group.origin.kind === "subscription";
  const isActive = activeTarget?.kind === "proxyGroup" && activeTarget.id === groupId;
  const members = resolved?.members ?? group.members;
  const memberName = (key: string | null) => {
    if (!key) return t("proxyGroups.detail.unknownMember");
    const member = members.find((m) => m.key === key);
    return member?.identity.remarks ?? t("proxyGroups.detail.unknownMember");
  };

  const switchTo = async (memberKey: string) => {
    setSwitchingKey(memberKey);
    try {
      await switchProxyGroupMember(groupId, memberKey);
    } finally {
      setSwitchingKey(null);
    }
  };

  const askDelete = async () => {
    const refs = proxyGroupReferences(groupId, activeTarget, routes, ruleBlocks);
    const lines: string[] = [];
    if (refs.isActiveTarget) lines.push(t("proxyGroups.detail.refActive"));
    for (const name of refs.routeFinalNames)
      lines.push(t("proxyGroups.detail.refRouteFinal", { name }));
    for (const ref of refs.ruleRefs)
      lines.push(t("proxyGroups.detail.refRule", { block: ref.blockName, rule: ref.ruleRemarks }));
    const ok = await confirm({
      title: t("proxyGroups.detail.deleteTitle", { name: group.name }),
      body: (
        <>
          <div>{t("proxyGroups.detail.deleteBody")}</div>
          {lines.length > 0 && (
            <ul style={{ margin: "8px 0 0", paddingLeft: 18 }}>
              {lines.map((line) => (
                <li key={line}>{line}</li>
              ))}
            </ul>
          )}
        </>
      ),
      confirmLabel: t("proxyGroups.detail.delete"),
    });
    if (!ok) return;
    await removeProxyGroup(groupId);
    onDeleted();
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

      {runtime && (
        <div style={{ marginTop: 12 }}>
          <SectionLabel>{t("proxyGroups.detail.runtime")}</SectionLabel>
          {group.mode === "manual" ? (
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
      {members.map((member) => (
        <ProxyGroupMemberRow
          key={member.key}
          member={member}
          runtime={runtime}
          switching={switchingKey != null}
          onSwitch={
            runtime && group.mode === "manual" ? () => void switchTo(member.key) : undefined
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
