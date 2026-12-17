import { useEffect, useRef, useState } from "react";
import { ActionsSheet, BesideSheet, type SheetActionItem } from "../../components";
import { useT } from "../../i18n";
import type { ProxyGroup } from "../../lib/bridge";
import { bridge } from "../../lib/bridge-provider";
import { errorCode, errorMessage } from "../../store/errors";
import { useAppStore } from "../../store/useAppStore";
import { PingActionsSheet } from "../profiles/PingActionsSheet";
import { confirmDeleteProxyGroup } from "./deleteGroup";
import { useAppStateSnapshot, useResolvedProxyGroupMembers } from "./hooks";
import {
  isCurrentScopeRequest,
  proxyGroupPingPlan,
  proxyGroupPingStatus,
  proxyGroupPingSub,
  scopeFailureBlocks,
} from "./ping";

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
  const refreshState = useAppStore((s) => s.refreshState);
  const stateRevision = useAppStore((s) => s.stateRevision);
  const pinging = useAppStore((s) => s.pinging.size > 0);
  const speedTesting = useAppStore((s) => s.speedTesting.size > 0);
  const busy = pinging || speedTesting;
  const snapshot = useAppStateSnapshot();
  const { resolved, error, loading } = useResolvedProxyGroupMembers(snapshot, group.id);
  const [pingOpen, setPingOpen] = useState(false);
  const [scopeBusy, setScopeBusy] = useState(false);
  // Kept across a revision advance: a stale failure is the truth about the
  // attempt, not something the next revision may hide. Only a revision
  // conflict blocks the next attempt; other failures stay visible as a notice
  // and a new request clears them.
  const [scopeError, setScopeError] = useState<{
    message: string;
    blocking: boolean;
    revision: number;
  } | null>(null);
  // A diagnosticScope reply may land after the sheet closed or moved to
  // another group: only the mounted, current request may act on it.
  const mounted = useRef(true);
  const requestSeq = useRef(0);
  const currentGroupId = useRef(group.id);
  currentGroupId.current = group.id;
  useEffect(() => {
    // StrictMode runs setup -> cleanup -> setup: the second setup must mark the
    // component mounted again or every later ping stays disabled.
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  const scopeNotice = scopeError?.message;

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
  const scopeBlocked =
    scopeError &&
    scopeFailureBlocks({
      blocking: scopeError.blocking,
      revision: scopeError.revision,
      stateRevision,
      status: pingStatus,
    })
      ? scopeError.message
      : undefined;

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
  const blockedReason = scopeBlocked ?? pingBlockedReason;
  const canPing = blockedReason == null && !busy && !scopeBusy;

  /** Closing the nested sheet while its scope is pending invalidates the
   *  request: a late reply must not start a test or close the outer sheet. */
  const cancelScopeRequest = () => {
    requestSeq.current += 1;
    setScopeBusy(false);
    setPingOpen(false);
  };

  // The backend freezes the allowed member list at the revision the UI
  // resolved it at; a conflict means nothing is probed and the sheet stays
  // open with the reason instead of closing as if the test ran.
  const runScopedTest = async (kind: "tcpPing" | "realPing" | "speed") => {
    if (blockedReason != null || plan.ids.length === 0) return;
    const request = ++requestSeq.current;
    const requestedGroupId = group.id;
    const stillCurrent = () =>
      isCurrentScopeRequest({
        mounted: mounted.current,
        request,
        currentRequest: requestSeq.current,
        groupId: requestedGroupId,
        currentGroupId: currentGroupId.current,
      });
    setScopeError(null);
    setScopeBusy(true);
    try {
      const scope = await bridge.diagnosticScope(requestedGroupId, stateRevision);
      if (!stillCurrent()) return;
      if (scope.memberProfileIds.length === 0) {
        setScopeError({
          blocking: false,
          revision: stateRevision,
          message: scope.unavailableMembers
            ? `${t("proxyGroups.ping.noMembers")} · ${t("proxyGroups.ping.skipped", {
                count: scope.unavailableMembers,
              })}`
            : t("proxyGroups.ping.noMembers"),
        });
        setScopeBusy(false);
        return;
      }
      if (scope.unavailableMembers) {
        notify(t("proxyGroups.ping.skipped", { count: scope.unavailableMembers }));
      }
      setScopeBusy(false);
      // The sheets close on admission, not on dispatch: a conflict at the
      // batch entry leaves them open with the reason. The batch runs on.
      void testProfiles(
        scope.memberProfileIds,
        kind,
        { groupId: scope.groupId, expectedRevision: scope.revision },
        () => {
          if (!stillCurrent()) return;
          setPingOpen(false);
          onClose();
        },
      ).catch((e: unknown) => {
        notify(
          errorCode(e) === "revisionConflict"
            ? t("proxyGroups.ping.revisionConflict")
            : t("store.ping.testFailed", { error: errorMessage(e) }),
        );
      });
    } catch (e) {
      if (!stillCurrent()) return;
      const conflict = errorCode(e) === "revisionConflict";
      setScopeError({
        blocking: conflict,
        revision: stateRevision,
        message: conflict
          ? t("proxyGroups.ping.revisionConflict")
          : t("proxyGroups.ping.scopeFailed", { error: errorMessage(e) }),
      });
      setScopeBusy(false);
      // Adopt the canonical revision so a retry (or reopen) is unblocked; the
      // original conflict stays on screen even if this read fails.
      if (conflict) void refreshState();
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
      sub: proxyGroupPingSub({ blockedReason, scopeNotice, pingSub }),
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
            onClose={cancelScopeRequest}
            blockedReason={blockedReason}
            notice={scopeNotice}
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
