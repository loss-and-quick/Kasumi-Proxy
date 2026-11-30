import { z } from "zod";
import type {
  AssetDraftIssue,
  AssetDraftIssueKind,
  CoreEngine,
  Protocol,
  RoutingRule_Serialize as RoutingRule,
} from "../../generated/bindings";
import {
  DEFAULT_CORE_BY_PROTOCOL,
  LOCKED_CORE_BY_PROTOCOL,
  LOCKED_CORE_PROTOCOLS,
  PROTOCOL_OPTS,
} from "../../generated/defaults";
import { RoutingRule_DeserializeSchema, RoutingRuleSchema } from "../../generated/schemas";
import type { DictKey, I18nFormatters, Translate } from "../../i18n";
import { routeTargetToLegacy } from "../../lib/routes";
import { uid } from "../../lib/utils";

export { LOCKED_CORE_BY_PROTOCOL, LOCKED_CORE_PROTOCOLS };

const PROTOCOL_LABEL_KEYS: Record<Protocol, DictKey> = {
  anytls: "settings.protocol.anytls",
  custom: "settings.protocol.custom",
  http: "settings.protocol.http",
  hysteria2: "settings.protocol.hysteria2",
  naive: "settings.protocol.naive",
  shadowsocks: "settings.protocol.shadowsocks",
  shadowtls: "settings.protocol.shadowtls",
  socks: "settings.protocol.socks",
  trojan: "settings.protocol.trojan",
  tuic: "settings.protocol.tuic",
  vless: "settings.protocol.vless",
  vmess: "settings.protocol.vmess",
  wireguard: "settings.protocol.wireguard",
};

const OUTBOUND_LABEL_KEYS = {
  block: "routingSheet.outbound.block",
  direct: "routingSheet.outbound.direct",
  proxy: "routingSheet.outbound.proxy",
} as const satisfies Record<string, DictKey>;

export function protocolLabel(t: Translate, protocol: Protocol): string {
  return t(PROTOCOL_LABEL_KEYS[protocol]);
}

function outboundLabel(
  target: RoutingRule["target"],
  t: Translate,
  resolveName?: (target: RoutingRule["target"]) => string | undefined,
): string {
  const tag = routeTargetToLegacy(target);
  const key = OUTBOUND_LABEL_KEYS[tag as keyof typeof OUTBOUND_LABEL_KEYS];
  if (key && target.kind !== "profile") return t(key);
  return resolveName?.(target) ?? tag;
}

export function ruleSummary(
  rule: RoutingRule,
  t: Translate,
  formatters: I18nFormatters,
  resolveOutboundName?: (target: RoutingRule["target"]) => string | undefined,
): string {
  const parts: string[] = [];
  if (rule.domain?.length)
    parts.push(t("settings.routingRuleDomains", { count: rule.domain.length }));
  if (rule.ip?.length) parts.push(t("settings.routingRuleIps", { count: rule.ip.length }));
  if (rule.port) parts.push(t("settings.routingRulePort", { value: rule.port }));
  if (rule.network) parts.push(t("settings.routingRuleNetwork", { value: rule.network }));
  if (rule.protocol?.length)
    parts.push(
      t("settings.routingRuleProtocols", {
        value: formatters.formatList(rule.protocol),
      }),
    );
  if (rule.process?.length)
    parts.push(t("settings.routingRuleProcesses", { count: rule.process.length }));
  if (rule.packageName?.length)
    parts.push(t("settings.routingRulePackages", { count: rule.packageName.length }));
  if (rule.sourceIp?.length)
    parts.push(t("settings.routingRuleSourceIps", { count: rule.sourceIp.length }));
  if (!parts.length) parts.push(t("settings.routingRuleNoMatch"));
  parts.push(`→ ${outboundLabel(rule.target, t, resolveOutboundName)}`);
  return parts.join(" · ");
}

/**
 * Whether the catch-all at `index` shadows nothing but the automatic tail, which
 * already ends in the proxy fallback — so the rule costs the IP check and buys nothing.
 */
export function isRedundantCatchAll(rules: RoutingRule[], index: number): boolean {
  if (
    index < 0 ||
    index >= rules.length ||
    !rules[index] ||
    routeTargetToLegacy(rules[index].target) !== "proxy"
  )
    return false;
  return !rules.slice(index + 1).some((rule) => rule.enabled);
}

export function ruleIcon(rule: RoutingRule): string {
  const tag = routeTargetToLegacy(rule.target);
  if (tag === "direct") return "near_me";
  if (tag === "block") return "block";
  return "alt_route";
}

export function formatUpdatedAt(
  value: number | null,
  t: Translate,
  formatters: I18nFormatters,
): string {
  return value ? formatters.formatDateTime(value) : t("settings.assetNotDownloaded");
}

const V2rayNGRulesetItemSchema = RoutingRule_DeserializeSchema.omit({
  id: true,
  remarks: true,
}).extend({
  remarks: z.string().optional(),
});
const RulesArraySchema = z.union([
  z.array(RoutingRuleSchema),
  z.array(V2rayNGRulesetItemSchema).transform((items) =>
    items.map((item) => ({
      ...item,
      id: uid(),
      remarks: item.remarks ?? "",
    })),
  ),
]);

export function parseRoutingRulesJson(text: string): { ok: boolean; rules: RoutingRule[] } {
  try {
    const result = RulesArraySchema.safeParse(JSON.parse(text));
    if (result.success) {
      const rules: RoutingRule[] = result.data.map((r) => ({
        ...r,
        target: r.target ?? { kind: "active" as const },
      }));
      return { ok: rules.length > 0, rules };
    }
  } catch {
    // fall through
  }
  return { ok: false, rules: [] };
}

// ------------------------------------------------------------
// Core-per-protocol presets
// ------------------------------------------------------------

export type CoresPreset = "default" | CoreEngine | "custom";
type CoreMap = Partial<Record<Protocol, CoreEngine>>;

const switchable = PROTOCOL_OPTS.filter((p) => !LOCKED_CORE_PROTOCOLS.includes(p));

const effectiveCore = (map: CoreMap | undefined, protocol: Protocol): CoreEngine =>
  map?.[protocol] ?? DEFAULT_CORE_BY_PROTOCOL[protocol];

/** Which preset the stored map amounts to. Only switchable protocols count, so a
 *  stale override on a locked protocol doesn't turn the map into "custom". */
export function coresPreset(map: CoreMap | undefined): CoresPreset {
  const hasSwitchableOverrides = switchable.some((p) => map?.[p] !== undefined);
  if (!hasSwitchableOverrides) {
    return "default";
  }
  if (
    PROTOCOL_OPTS.every(
      (p) => map?.[p] === undefined || map?.[p] === DEFAULT_CORE_BY_PROTOCOL[p],
    ) &&
    LOCKED_CORE_PROTOCOLS.some((p) => map?.[p] !== undefined)
  ) {
    return "default";
  }
  for (const core of ["xray", "sing-box"] as const) {
    if (switchable.every((p) => effectiveCore(map, p) === core)) return core;
  }
  return "custom";
}

/** The map a preset stands for: `{}` defers to the per-protocol defaults; a single
 *  core pins every switchable protocol to it and leaves the locked ones alone. */
export function applyCoresPreset(preset: Exclude<CoresPreset, "custom">): CoreMap {
  if (preset === "default") return {};
  return Object.fromEntries(switchable.map((p) => [p, preset]));
}

export type AssetDraft = { remarks: string; url: string };

type Errors = Partial<Record<keyof AssetDraft, string>>;

export function translateAssetIssue(
  issue: AssetDraftIssueKind,
  t: (key: AssetErrorKey) => string,
): string {
  switch (issue) {
    case "filenameEmpty":
      return t("assetSheet.validation.filename");
    case "filenameUnsafe":
      return t("assetSheet.validation.filenameUnsafe");
    case "filenameTaken":
      return t("assetSheet.validation.filenameTaken");
    case "urlInvalid":
      return t("assetSheet.validation.url");
  }
}

export function issuesToAssetErrors(
  issues: AssetDraftIssue[],
  t: (key: AssetErrorKey) => string,
): Errors {
  const errors: Errors = {};
  for (const issue of issues) {
    if (issue.field === "remarks" || issue.field === "url") {
      errors[issue.field] = translateAssetIssue(issue.issue, t);
    }
  }
  return errors;
}

/** What's wrong with a draft, mirroring the backend's `safe_filename`, which
 *  refuses to download into a name that could leave the assets folder. */
export function assetDraftErrors(
  draft: AssetDraft,
  takenNames: string[],
  t: (key: AssetErrorKey) => string,
): Errors {
  const errors: Errors = {};
  const name = draft.remarks.trim();
  const url = draft.url.trim();
  if (!name) errors.remarks = t("assetSheet.validation.filename");
  else if (/[/\\"]/.test(name) || name.includes(".."))
    errors.remarks = t("assetSheet.validation.filenameUnsafe");
  else if (takenNames.includes(name)) errors.remarks = t("assetSheet.validation.filenameTaken");
  if (!/^https?:\/\/\S+$/i.test(url)) errors.url = t("assetSheet.validation.url");
  return errors;
}

export type AssetErrorKey =
  | "assetSheet.validation.filename"
  | "assetSheet.validation.filenameUnsafe"
  | "assetSheet.validation.filenameTaken"
  | "assetSheet.validation.url";
