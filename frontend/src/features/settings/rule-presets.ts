// ============================================================
// features/settings/rule-presets.ts
// Quick-add templates for common single rules. Each one becomes a full
// RoutingRule (with a generated id) in the open block when the user taps it.
// ============================================================

import type { DictKey } from "../../i18n";
import type { RoutingRule } from "../../lib/bridge";
import { uid } from "../../lib/utils";

export type QuickRule = {
  id: string;
  labelKey: DictKey;
  icon: string;
  rule: Omit<RoutingRule, "id" | "remarks" | "enabled">;
};

export const QUICK_RULES: QuickRule[] = [
  {
    id: "ads",
    labelKey: "settings.rulePreset.ads",
    icon: "block",
    rule: { target: { kind: "block" }, domain: ["geosite:category-ads-all"] },
  },
  {
    id: "private",
    labelKey: "settings.rulePreset.private",
    icon: "near_me",
    rule: { target: { kind: "direct" }, ip: ["geoip:private"] },
  },
  {
    id: "cn",
    labelKey: "settings.rulePreset.cn",
    icon: "public",
    rule: { target: { kind: "direct" }, domain: ["geosite:cn"], ip: ["geoip:cn"] },
  },
  {
    id: "quic",
    labelKey: "settings.rulePreset.blockQuic",
    icon: "block",
    rule: { target: { kind: "block" }, network: "udp", port: "443" },
  },
];

export function makeQuickRule(quick: QuickRule, name: string): RoutingRule {
  return { id: uid(), remarks: name, enabled: true, ...quick.rule };
}
