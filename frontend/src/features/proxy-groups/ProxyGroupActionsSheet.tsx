import { useState } from "react";
import { ActionsSheet, BesideSheet, type SheetActionItem } from "../../components";
import { useT } from "../../i18n";
import type { ProxyGroup } from "../../lib/bridge";
import { bridge } from "../../lib/bridge-provider";
import { errorCode, errorMessage } from "../../store/errors";
import { useAppStore } from "../../store/useAppStore";
import { PingActionsSheet } from "../profiles/PingActionsSheet";
import { confirmDeleteProxyGroup } from "./deleteGroup";
import { useAppStateSnapshot, useResolvedProxyGroupMembers } from "./hooks";
import { proxyGroupPingPlan, proxyGroupPingStatus } from "./ping";

/**
 * The overflow sheet of one proxy-group row: the same action list a profile
 * row offers where the domain has an equivalent (use, edit, ping, clone,
 * delete), with ping testing this group's resolved member profiles.
 */
export function ProxyGroupActionsSheet({
  group,
  onClose,
  onEdit,
  onClone,
  onDeleted,
}: {
  group: ProxyGroup;
  onClose: () => void;
  onEdit: (group: ProxyGroup) => void;
  onClone: (group: ProxyGroup) => void;
  onDeleted: () => void;
}) {
  const t = useT();
  const activeTarget = useAppStore((s) => s.activeTarget);
  const setActiveTarget = useAppStore((s) => s.setActiveTarget);
  const testProfiles = useAppStore((s) => s.testProfiles);
  const notify = useAppStore((s) => s.notify);
  const stateRevision = useAppStore((s) => s.stateRevision);
  const pinging = useAppStore((s) => s.pinging.size > 0);
  const speedTesting = useAppStore((s) => s.speedTesting.size > 0);
  const busy = pinging || speedTesting;
  const snapshot = useAppStateSnapshot();
  const { resolved, error, loading } = useResolvedProxyGroupMembers(snapshot, group.id);
  const [pingOpen, setPingOpen] = useState(false);
  const [scopeBusy, setScopeBusy] = useState(false);
  // A conflict belongs to the revision it was seen at: once the state moves on,
  // the next attempt validates against the new one instead of staying blocked.
  const [scopeError, setScopeError] = useState<{ revision: number; message: string } | null>(null);
  const scopeErrorText =
    scopeError && scopeError.revision === stateRevision ? scopeError.message : null;

  const providerOwned = group.origin.kind === "subscription";
  const isActive = activeTarget?.kind === "proxyGroup" && activeTarget.id === group.id;
  // Ping tests what the domain currently resolves for this group: stored
  // snapshots of an unfetched subscription are not pingable profiles.
  const plan = proxyGroupPingPlan(resolved?.members ?? null);
  const pingStatus = proxyGroupPingStatus({
    resolved: resolved != null,
    loading,
    error,
    ids: plan.ids.length,
  });

  let pingSub: string;
  if (pingStatus === "failed")
    pingSub = t("proxyGroups.ping.resolveFailed", { error: error ?? "" });
  else if (pingStatus === "resolving") pingSub = t("proxyGroups.ping.resolving");
  else if (pingStatus === "empty") pingSub = t("proxyGroups.ping.noMembers");
  else {
    pingSub = t("proxyGroups.ping.members", { count: plan.ids.length });
    if (plan.unavailable) {
      pingSub += ` · ${t("proxyGroups.ping.skipped", { count: plan.unavailable })}`;
    }
  }
  // The same reason blocks the ping action and every action of the nested
  // sheet: after a revision advance the member ids above are no longer current.
  const pingBlockedReason = pingStatus === "ready" ? undefined : pingSub;
  const blockedReason = scopeErrorText ?? pingBlockedReason;
  const canPing = blockedReason == null && !busy && !scopeBusy;

  // The backend freezes the allowed member list at the revision the UI
  // resolved it at; a conflict means nothing is probed and the sheet stays
  // open with the reason instead of closing as if the test ran.
  const runScopedTest = async (kind: "tcpPing" | "realPing" | "speed") => {
    if (blockedReason != null || plan.ids.length === 0) return;
    setScopeBusy(true);
    try {
      const scope = await bridge.diagnosticScope(group.id, stateRevision);
      if (scope.memberProfileIds.length === 0) {
        setScopeError({
          revision: stateRevision,
          message: t("proxyGroups.ping.noMembers"),
        });
        setScopeBusy(false);
        return;
      }
      setScopeBusy(false);
      setPingOpen(false);
      onClose();
      // The sheets are gone by now: a rejected run must still reach the user.
      void testProfiles(scope.memberProfileIds, kind).catch((e: unknown) => {
        notify(t("store.ping.testFailed", { error: errorMessage(e) }));
      });
    } catch (e) {
      setScopeError({
        revision: stateRevision,
        message:
          errorCode(e) === "revisionConflict"
            ? t("proxyGroups.ping.revisionConflict")
            : t("proxyGroups.ping.scopeFailed", { error: errorMessage(e) }),
      });
      setScopeBusy(false);
    }
  };

  const items: SheetActionItem[] = [];
  if (!isActive) {
    items.push({
      key: "use",
      icon: "play_arrow",
      label: t("proxyGroups.list.use"),
      onClick: () => {
        void setActiveTarget({ kind: "proxyGroup", id: group.id });
        onClose();
      },
    });
  }
  items.push(
    {
      key: "edit",
      icon: "edit",
      label: providerOwned ? t("proxyGroups.detail.view") : t("proxyGroups.detail.edit"),
      onClick: () => onEdit(group),
    },
    {
      key: "ping",
      icon: "speed",
      label: t("proxyGroups.ping.action"),
      sub: scopeErrorText ?? pingSub,
      disabled: !canPing,
      onClick: () => setPingOpen(true),
    },
    {
      key: "clone",
      icon: "content_copy",
      label: t("proxyGroups.detail.clone"),
      onClick: () => onClone(group),
    },
  );
  if (!providerOwned) {
    items.push({
      key: "delete",
      icon: "delete",
      label: t("proxyGroups.detail.delete"),
      danger: true,
      dividerBefore: true,
      onClick: () => {
        void confirmDeleteProxyGroup(group, t).then((deleted) => {
          if (deleted) onDeleted();
        });
      },
    });
  }

  return (
    <>
      <ActionsSheet open title={group.name} onClose={onClose} items={items} />
      {pingOpen && (
        <BesideSheet>
          <PingActionsSheet
            open
            title={t("proxyGroups.ping.title")}
            onClose={() => setPingOpen(false)}
            blockedReason={blockedReason}
            pinging={pinging || scopeBusy}
            speedTesting={speedTesting}
            onTestAll={(kind) => {
              void runScopedTest(kind);
            }}
          />
        </BesideSheet>
      )}
    </>
  );
}
