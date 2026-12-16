import { confirm } from "../../components";
import type { Vars } from "../../i18n/runtime";
import type { DictKey } from "../../i18n/types";
import type { ProxyGroup } from "../../lib/bridge";
import { useAppStore } from "../../store/useAppStore";
import { proxyGroupReferences } from "./labels";

type Translate = (key: DictKey, args?: Vars) => string;

/**
 * The one delete guard for a proxy group, shared by its detail sheet and its
 * overflow sheet: list every reference first, then remove only on confirm.
 * Returns whether the group was deleted.
 */
export async function confirmDeleteProxyGroup(group: ProxyGroup, t: Translate): Promise<boolean> {
  const { activeTarget, routes, ruleBlocks, removeProxyGroup } = useAppStore.getState();
  const refs = proxyGroupReferences(group.id, activeTarget, routes, ruleBlocks);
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
  if (!ok) return false;
  await removeProxyGroup(group.id);
  return true;
}
