// ============================================================
// features/profiles/DeleteProxyGroupDialog.tsx
// Confirmation dialog before deleting a ProxyGroup, listing usages.
// ============================================================

import { Btn, Dialog } from "../../components";
import type { ProxyGroup } from "../../generated/bindings";
import { useFormatters, useT } from "../../i18n";
import { findProxyGroupUsages, type ProxyGroupUsage } from "../../lib/proxy-groups";
import { useAppStore } from "../../store/useAppStore";

export function DeleteProxyGroupDialog({
  group,
  usage: usageProp,
  onClose,
  onConfirm,
}: {
  group: ProxyGroup | null;
  usage?: ProxyGroupUsage;
  onClose: () => void;
  onConfirm: (group: ProxyGroup) => void;
}) {
  const t = useT();
  const { formatList } = useFormatters();
  const activeTarget = useAppStore((s) => s.activeTarget);
  const routes = useAppStore((s) => s.routes);
  const ruleBlocks = useAppStore((s) => s.ruleBlocks);

  if (!group) return null;

  const usage =
    usageProp ??
    findProxyGroupUsages(group.id, {
      activeTarget,
      routes,
      ruleBlocks,
    });

  return (
    <Dialog
      open={!!group}
      icon="delete"
      iconColor={{ bg: "var(--error-container)", fg: "oklch(0.92 0.04 25)" }}
      title={t("proxyGroups.delete.title")}
      onClose={onClose}
      actions={
        <>
          <Btn variant="text" onClick={onClose}>
            {t("profiles.confirmDelGroup.cancel")}
          </Btn>
          <Btn variant="error" onClick={() => onConfirm(group)}>
            {t("profiles.confirmDel.delete")}
          </Btn>
        </>
      }
    >
      <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
        <div>{t("proxyGroups.delete.body", { name: group.name })}</div>

        {usage.isActive && (
          <div
            style={{
              padding: "8px 10px",
              borderRadius: 6,
              background: "var(--error-container)",
              color: "var(--on-error-container)",
              fontSize: 12.5,
            }}
          >
            {t("proxyGroups.delete.activeWarning")}
          </div>
        )}

        {usage.attachedRoutes.length > 0 && (
          <div style={{ fontSize: 13, color: "var(--warn)" }}>
            {t("proxyGroups.delete.routesWarning", {
              routes: formatList(usage.attachedRoutes.map((r) => r.name)),
            })}
          </div>
        )}

        {usage.finalTargetRoutes.length > 0 && (
          <div style={{ fontSize: 13, color: "var(--warn)" }}>
            {t("proxyGroups.delete.finalWarning", {
              routes: formatList(usage.finalTargetRoutes.map((r) => r.name)),
            })}
          </div>
        )}

        {usage.referencingRules.length > 0 && (
          <div style={{ fontSize: 13, color: "var(--warn)" }}>
            {t("proxyGroups.delete.rulesWarning", {
              rules: formatList(
                usage.referencingRules.map((r) => `${r.routeName} (${r.ruleRemarks})`),
              ),
            })}
          </div>
        )}
      </div>
    </Dialog>
  );
}
