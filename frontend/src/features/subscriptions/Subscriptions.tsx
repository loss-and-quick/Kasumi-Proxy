// ============================================================
// features/subscriptions/Subscriptions.tsx
// Manage remote profile sources.
// ============================================================
import { lazy, Suspense, useEffect, useMemo, useRef, useState } from "react";
import { AppBar, Btn, Card, Dialog, Icon, IconBtn, Sheet, SheetAction } from "../../components";
import type { SubWarning } from "../../generated/bindings";
import { useT } from "../../i18n";
import type { SubDraft } from "../../lib/add-input";
import type { Group, Subscription } from "../../lib/bridge";
import { bridge } from "../../lib/bridge-provider";
import { BASE_GROUP_ID, type GroupChoice } from "../../lib/groups";
import { errorMessage, wasReported } from "../../store/errors";
import { useAppStore } from "../../store/useAppStore";
import { AddSheet } from "../add/AddSheet";
import { copyText } from "../profiles/clipboard";
import { AuditSheet } from "./AuditSheet";
import { deleteSubscription } from "./delete-sub";
import { IdentityNotice } from "./IdentityNotice";
import { ProposedChangesSheet } from "./ProposedChangesSheet";
import { SubCard, WarningsSheet } from "./SubCard";
import { SubEditSheet } from "./SubEditSheet";
import { displayTitle } from "./sub-display";
import { saveSubEditorSession } from "./sub-edit";

const ManageGroupsSheet = lazy(() =>
  import("../profiles/ManageGroupsSheet").then((module) => ({
    default: module.ManageGroupsSheet,
  })),
);

export default function Subscriptions({
  onOpenGroup,
}: {
  /** Show the group's profiles on the Profiles screen. */
  onOpenGroup: (groupId: string) => void;
}) {
  const subs = useAppStore((s) => s.subscriptions);
  const groups = useAppStore((s) => s.groups);
  const profiles = useAppStore((s) => s.profiles);
  const notify = useAppStore((s) => s.notify);
  const upsertSub = useAppStore((s) => s.upsertSub);
  const saveSubscription = useAppStore((s) => s.saveSubscription);
  const removeSub = useAppStore((s) => s.removeSub);
  const updateSub = useAppStore((s) => s.updateSub);
  const updateAllSubs = useAppStore((s) => s.updateAllSubs);
  const updatingSubs = useAppStore((s) => s.updatingSubs);
  const t = useT();

  const [addOpen, setAddOpen] = useState(false);
  const addDefaultGroup = useMemo<GroupChoice>(() => ({ id: BASE_GROUP_ID }), []);
  const [edit, setEdit] = useState<Subscription | "new" | null>(null);
  const editSessionRef = useRef(0);
  const openEditor = (target: Subscription | "new" | null) => {
    editSessionRef.current += 1;
    setEdit(target);
  };
  // What the Add sheet handed the editor; the sheet stays open beneath it.
  const [newDraft, setNewDraft] = useState<SubDraft | undefined>(undefined);
  const [confirmDel, setConfirmDel] = useState<Subscription | null>(null);
  const [delGroupToo, setDelGroupToo] = useState(true);
  const [manageGroupsOpen, setManageGroupsOpen] = useState(false);
  // The group made for the subscription being deleted, when it would be left empty.
  const [groupLeftEmpty, setGroupLeftEmpty] = useState<Group | null>(null);
  const [ownershipLoading, setOwnershipLoading] = useState(false);
  const [ownershipError, setOwnershipError] = useState<string | null>(null);
  const confirmDelId = confirmDel?.id ?? null;
  const prevConfirmDelIdRef = useRef<string | null>(null);
  // Revalidate ownership when profiles, groups, or subs change while the dialog is open,
  // keeping the previous result visible until the fresh lookup resolves.
  // biome-ignore lint/correctness/useExhaustiveDependencies: re-query backend ownership when profiles, groups, or subs change while the dialog is open.
  useEffect(() => {
    const idChanged = prevConfirmDelIdRef.current !== confirmDelId;
    prevConfirmDelIdRef.current = confirmDelId;
    if (!confirmDelId) {
      setGroupLeftEmpty(null);
      setOwnershipLoading(false);
      setOwnershipError(null);
      return;
    }
    let alive = true;
    if (idChanged) {
      setGroupLeftEmpty(null);
      setOwnershipError(null);
    }
    // Every recheck disables the confirmation until its own answer lands, so the
    // dialog cannot be confirmed against an ownership verdict that just went stale.
    setOwnershipLoading(true);
    bridge
      .subOwnership(confirmDelId)
      .then((info) => {
        if (alive) {
          setGroupLeftEmpty(info.emptyOwnedGroup);
          setOwnershipError(null);
          setOwnershipLoading(false);
        }
      })
      .catch((e: unknown) => {
        if (alive) {
          setGroupLeftEmpty(null);
          setOwnershipError(errorMessage(e));
          setOwnershipLoading(false);
        }
      });
    return () => {
      alive = false;
    };
  }, [confirmDelId, profiles, groups, subs]);
  const [revealed, setRevealed] = useState<Record<string, boolean>>({});
  const [exportOpen, setExportOpen] = useState(false);
  const [warningsOf, setWarningsOf] = useState<SubWarning[] | null>(null);
  // Sheets hold an id, so they follow the subscription as answers update it.
  const [changesOf, setChangesOf] = useState<string | null>(null);
  const [auditOf, setAuditOf] = useState<string | null>(null);
  const [menuOf, setMenuOf] = useState<string | null>(null);
  const byId = (id: string | null) => (id ? (subs.find((s) => s.id === id) ?? null) : null);
  const menuSub = byId(menuOf);

  const enabledCount = subs.filter((s) => s.enabled).length;
  const importedCount = subs.reduce((n, s) => n + s.count, 0);

  const exportCopy = async (text: string, count: number) => {
    setExportOpen(false);
    notify((await copyText(text)) ? t("subs.exportCopied", { count }) : text);
  };

  const copySubUrl = async (sub: Subscription) => {
    notify((await copyText(sub.url)) ? t("subs.urlCopied") : sub.url);
  };

  const openUrl = async (url: string) => {
    try {
      await bridge.openUrl(url);
    } catch {
      notify(t("subs.openLinkFailed"));
    }
  };

  const exportUrls = () => {
    const urls = subs.map((s) => s.url.trim()).filter(Boolean);
    if (!urls.length) return notify(t("subs.exportEmpty"));
    return exportCopy(urls.join("\n"), urls.length);
  };

  const exportJson = () => {
    if (!subs.length) return notify(t("subs.exportEmpty"));
    // Config-only fields; runtime/bookkeeping (id, count, lastUpdated, lastError,
    // prev/nextProfile) is intentionally dropped so the dump is portable.
    const payload = subs.map((s) => ({
      remarks: s.remarks,
      url: s.url,
      enabled: s.enabled,
      groupId: s.groupId,
      autoUpdate: s.autoUpdate,
      interval: s.interval,
      allowInsecure: s.allowInsecure,
      userAgent: s.userAgent,
      request: s.request,
      filter: s.filter,
      updateMode: s.updateMode,
      manualTitle: s.manualTitle,
      intervalOverride: s.intervalOverride,
    }));
    return exportCopy(JSON.stringify(payload, null, 2), payload.length);
  };

  return (
    <div className="app-region screen-enter">
      <AppBar
        title={t("subs.title")}
        subtitle={t("subs.subtitle", { active: enabledCount, imported: importedCount })}
        actions={
          <>
            <IconBtn
              name="folder_managed"
              title={t("profiles.manageGroups")}
              onClick={() => setManageGroupsOpen(true)}
            />
            <IconBtn
              name="ios_share"
              title={t("subs.export")}
              onClick={() => setExportOpen(true)}
            />
            <IconBtn
              name="cloud_sync"
              title={t("subs.updateAll")}
              onClick={() => void updateAllSubs()}
              disabled={updatingSubs.size > 0}
              spinning={updatingSubs.size > 0}
            />
            <IconBtn name="add" title={t("subs.add")} onClick={() => setAddOpen(true)} />
          </>
        }
      />

      <div className="scroll">
        <IdentityNotice />
        <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          {subs.map((s) => (
            <SubCard
              key={s.id}
              s={s}
              groupName={groups.find((g) => g.id === (s.groupId ?? BASE_GROUP_ID))?.name ?? ""}
              onOpenGroup={() => onOpenGroup(s.groupId ?? BASE_GROUP_ID)}
              revealed={!!revealed[s.id]}
              onReveal={() => setRevealed((r) => ({ ...r, [s.id]: !r[s.id] }))}
              onToggle={(enabled) => upsertSub({ ...s, enabled }, s)}
              updating={updatingSubs.has(s.id)}
              onUpdate={() => void updateSub(s.id)}
              onEdit={() => openEditor(s)}
              onMore={() => setMenuOf(s.id)}
              onOpenUrl={(url) => void openUrl(url)}
              onShowWarnings={() => setWarningsOf(s.warnings ?? [])}
              onShowChanges={() => setChangesOf(s.id)}
            />
          ))}
        </div>

        {subs.length === 0 && (
          <Btn
            variant="tonal"
            block
            icon="add"
            style={{ marginTop: 14 }}
            onClick={() => setAddOpen(true)}
          >
            {t("subs.addBtn")}
          </Btn>
        )}
        <Card
          className="flat"
          style={{ marginTop: 14, display: "flex", gap: 12, alignItems: "flex-start" }}
        >
          <Icon name="info" style={{ color: "var(--on-surface-faint)", fontSize: 20 }} />
          <div style={{ fontSize: 12.5, color: "var(--on-surface-variant)", lineHeight: 1.5 }}>
            {t("subs.infoText")}
          </div>
        </Card>
      </div>

      <AddSheet
        open={addOpen}
        onClose={() => setAddOpen(false)}
        defaultGroup={addDefaultGroup}
        onManualSub={(draft) => {
          setNewDraft(draft);
          openEditor("new");
        }}
        onDone={({ subs: added, profiles, profileGroup, routes }) => {
          if (added) notify(t("subs.imported", { count: added }));
          if (routes) notify(t("add.routingImported", { count: routes }));
          // Pasted profile links live on the Profiles screen; show them there.
          if (profiles && profileGroup) onOpenGroup(profileGroup);
        }}
      />

      <Sheet open={exportOpen} title={t("subs.export")} onClose={() => setExportOpen(false)}>
        <div style={{ fontSize: 12.5, color: "var(--on-surface-variant)", marginBottom: 12 }}>
          {t("subs.exportHint")}
        </div>
        <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          <Btn variant="tonal" block icon="link" onClick={() => void exportUrls()}>
            {t("subs.exportUrls")}
          </Btn>
          <Btn variant="tonal" block icon="data_object" onClick={() => void exportJson()}>
            {t("subs.exportJson")}
          </Btn>
        </div>
      </Sheet>

      <SubEditSheet
        open={!!edit}
        sub={edit === "new" ? null : edit}
        draft={edit === "new" ? newDraft : undefined}
        onClose={() => openEditor(null)}
        onSave={async (data, group) => {
          const isNew = edit === "new";
          const original = edit && edit !== "new" ? edit : undefined;
          await saveSubEditorSession({
            editSessionRef,
            isNew,
            save: () => saveSubscription(data, group, original),
            closeEditor: () => openEditor(null),
            closeAddSheet: () => setAddOpen(false),
            onSaved: () => {
              if (isNew) {
                // A new subscription is fetched straight away; the card shows the result.
                void updateSub(data.id);
              } else notify(t("subs.saved"));
            },
            onError: (e) => {
              if (!wasReported(e))
                notify(
                  t("store.service.error", { error: String(e instanceof Error ? e.message : e) }),
                );
            },
          });
        }}
      />

      <WarningsSheet warnings={warningsOf} onClose={() => setWarningsOf(null)} />

      <ProposedChangesSheet sub={byId(changesOf)} onClose={() => setChangesOf(null)} />
      <AuditSheet sub={byId(auditOf)} onClose={() => setAuditOf(null)} />

      <Sheet
        open={!!menuSub}
        title={menuSub ? displayTitle(menuSub) : ""}
        onClose={() => setMenuOf(null)}
      >
        {menuSub && (
          <div style={{ display: "flex", flexDirection: "column" }}>
            <SheetAction
              icon="content_copy"
              label={t("subs.copyUrl")}
              onClick={() => {
                setMenuOf(null);
                void copySubUrl(menuSub);
              }}
            />
            <SheetAction
              icon="history"
              label={t("subs.menu.history")}
              sub={t("subs.menu.historySub", { count: menuSub.audit?.length ?? 0 })}
              onClick={() => {
                setMenuOf(null);
                setAuditOf(menuSub.id);
              }}
            />
            <SheetAction
              icon="delete"
              label={t("subs.deleteAction")}
              danger
              onClick={() => {
                setMenuOf(null);
                setDelGroupToo(true);
                setGroupLeftEmpty(null);
                setOwnershipError(null);
                setOwnershipLoading(true);
                setConfirmDel(menuSub);
              }}
            />
          </div>
        )}
      </Sheet>

      <Dialog
        open={!!confirmDel}
        icon="delete"
        iconColor={{ bg: "var(--error-container)", fg: "oklch(0.92 0.04 25)" }}
        title={t("subs.confirmDel.title")}
        onClose={() => setConfirmDel(null)}
        actions={
          <>
            <Btn variant="text" onClick={() => setConfirmDel(null)}>
              {t("subs.confirmDel.cancel")}
            </Btn>
            <Btn
              variant="error"
              disabled={ownershipLoading}
              onClick={() => {
                const target = confirmDel;
                const withGroup = !!groupLeftEmpty && delGroupToo;
                setConfirmDel(null);
                if (!target) return;
                void deleteSubscription(() => removeSub(target.id, withGroup), notify, {
                  deleted: t("subs.deleted"),
                  error: (error) => t("store.service.error", { error }),
                });
              }}
            >
              {t("subs.confirmDel.delete")}
            </Btn>
          </>
        }
      >
        {t("subs.confirmDel.prefix")}{" "}
        <b style={{ color: "var(--on-surface)" }}>{confirmDel?.remarks}</b>?{" "}
        {t("subs.confirmDel.body")}
        {ownershipError && (
          <div className="hint" style={{ marginTop: 10, color: "var(--error)" }}>
            {ownershipError}
          </div>
        )}
        {groupLeftEmpty && (
          <label style={{ display: "flex", alignItems: "center", gap: 10, marginTop: 12 }}>
            <input
              type="checkbox"
              style={{ accentColor: "var(--primary)", width: 18, height: 18 }}
              checked={delGroupToo}
              onChange={(e) => setDelGroupToo(e.target.checked)}
            />
            <span>{t("subs.confirmDel.alsoGroup", { name: groupLeftEmpty.name })}</span>
          </label>
        )}
      </Dialog>

      {manageGroupsOpen && (
        <Suspense fallback={null}>
          <ManageGroupsSheet open onClose={() => setManageGroupsOpen(false)} />
        </Suspense>
      )}
    </div>
  );
}
