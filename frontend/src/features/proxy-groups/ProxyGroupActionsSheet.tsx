import { useState } from "react";
import { ActionsSheet, BesideSheet, type SheetActionItem } from "../../components";
import { useT } from "../../i18n";
import type { ProxyGroup } from "../../lib/bridge";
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
  const pinging = useAppStore((s) => s.pinging.size > 0);
  const speedTesting = useAppStore((s) => s.speedTesting.size > 0);
  const busy = pinging || speedTesting;
  const snapshot = useAppStateSnapshot();
  const { resolved, error, loading } = useResolvedProxyGroupMembers(snapshot, group.id);
  const [pingOpen, setPingOpen] = useState(false);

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
  const canPing = pingBlockedReason == null && !busy;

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
      sub: pingSub,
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
            blockedReason={pingBlockedReason}
            pinging={pinging}
            speedTesting={speedTesting}
            onTestAll={(kind) => {
              // A no-op must not close the sheet silently: keep it open with
              // the reason while the plan is stale or empty.
              if (pingBlockedReason != null || plan.ids.length === 0) return;
              void testProfiles(plan.ids, kind);
              setPingOpen(false);
              onClose();
            }}
          />
        </BesideSheet>
      )}
    </>
  );
}
