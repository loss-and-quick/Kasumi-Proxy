// ============================================================
// features/routes/labels.ts
// How routes, their outbounds and who they apply to read in the UI.
// ============================================================

import type {
  CoreEngine,
  CoreResolution,
  Group,
  Route,
  RouteTarget,
  TargetFallback,
  XrayOnlySetting,
} from "../../generated/bindings";
import { type Translate, useFormatters, useT } from "../../i18n";
import { coreConflictText } from "../../lib/core-conflict";
import { isDefaultRoute, routeGroups, routeProfiles } from "../../lib/routes";
import { useAppStore } from "../../store/useAppStore";
import { type ProfileLabels, profileLabelText } from "../profiles/labels";

type T = ReturnType<typeof useT>;
type Formatters = ReturnType<typeof useFormatters>;

/** The default route is named in the user's language; others by the user. */
export const routeName = (route: Route, t: T) =>
  isDefaultRoute(route) ? t("routes.default") : route.name;

/**
 * An outbound as a title and what tells it apart. A profile that no longer
 * exists reads as the proxy, which is where the config builders send its
 * traffic, marked as deleted so the dangling pick doesn't pass unnoticed.
 */
export function outboundParts(
  tag: string,
  t: T,
  labels: ProfileLabels,
  proxyGroups?: readonly { id: string; name: string }[],
): { title: string; sub?: string } {
  if (tag === "direct") return { title: t("routes.out.direct") };
  if (tag === "block") return { title: t("routes.out.block") };
  if (tag === "proxy" || !tag) return { title: t("routes.out.proxy") };
  // A stored profile id wins over the reserved `group:<id>` projection,
  // matching the backend's legacy decoding precedence; a typed target
  // (routeTargetLabel) never needs this guessing.
  const label = labels.get(tag);
  if (label) return { title: label.name, sub: label.detail.join(" · ") || undefined };
  // A proxy-group target rides the reserved legacy `group:<id>` projection
  // in this string field; naming it is display-only (picks write typed).
  const groupId = tag.trim().startsWith("group:") ? tag.trim().slice("group:".length) : null;
  if (groupId) {
    const group = proxyGroups?.find((g) => g.id === groupId);
    return group
      ? { title: group.name, sub: t("routes.out.proxyGroup") }
      : { title: t("routes.out.proxyGroup"), sub: t("routes.out.proxyGroupDeleted") };
  }
  return { title: t("routes.out.proxy"), sub: t("profiles.label.deleted") };
}

export function outboundLabel(
  tag: string,
  t: T,
  labels: ProfileLabels,
  proxyGroups?: readonly { id: string; name: string }[],
): string {
  const label = labels.get(tag);
  if (label) return profileLabelText(label);
  const groupId = tag.trim().startsWith("group:") ? tag.trim().slice("group:".length) : null;
  if (groupId) {
    const group = proxyGroups?.find((g) => g.id === groupId);
    return group ? group.name : t("routes.out.proxyGroupDeleted");
  }
  const { title, sub } = outboundParts(tag, t, labels, proxyGroups);
  return sub ? t("routes.out.deleted") : title;
}

/** A name for a typed route target. Unlike the legacy string field, the
 *  typed form keeps a profile whose id collides with the `group:` encoding
 *  distinct from the group of that id, so displays that have the typed
 *  target must prefer this over outboundLabel. */
export function routeTargetLabel(
  target: RouteTarget,
  t: T,
  labels: ProfileLabels,
  proxyGroups?: readonly { id: string; name: string }[],
): string {
  switch (target.kind) {
    case "active":
      return t("routes.out.proxy");
    case "direct":
      return t("routes.out.direct");
    case "block":
      return t("routes.out.block");
    case "proxyGroup": {
      const group = proxyGroups?.find((g) => g.id === target.id);
      return group ? group.name : t("routes.out.proxyGroupDeleted");
    }
    case "profile": {
      const label = labels.get(target.id);
      return label ? profileLabelText(label) : t("routes.out.deleted");
    }
  }
}

/** "Everyone else" (plus pinned profiles), or the groups and profiles a route lists. */
export function scopeSummary(
  route: Route,
  t: T,
  formatters: Formatters,
  groups: Group[],
  labels: ProfileLabels,
): string {
  const everyoneElse = isDefaultRoute(route) ? t("routes.scope.everyoneElse") : null;
  const groupNames = routeGroups(route)
    .map((id) => groups.find((g) => g.id === id)?.name)
    .filter((name): name is string => !!name);
  // A deleted profile listed here matches no one, so it isn't named.
  const profileNames = routeProfiles(route)
    .map((id) => labels.get(id))
    .filter((label) => !!label)
    .map(profileLabelText);
  if (!groupNames.length && !profileNames.length) return everyoneElse ?? t("routes.scope.nobody");
  // The default route covers everyone else, plus the profiles pinned to it.
  const parts: string[] = everyoneElse ? [everyoneElse] : [];
  if (groupNames.length) parts.push(formatters.formatList(groupNames));
  if (profileNames.length)
    parts.push(
      profileNames.length <= 2
        ? formatters.formatList(profileNames)
        : t("routes.scope.profiles", { count: profileNames.length }),
    );
  return parts.join(" · ");
}

/**
 * Why the active profile's core can't send a rule's traffic to the profile
 * `tag`, so the config builders send it through the active proxy: the
 * backend's `ruleTargetFallback`. Null for the built-in outbounds, a deleted
 * profile (named as such already) and the active profile, which is the proxy.
 */
export function targetFallback(
  tag: string,
  activeId: string | null,
  resolutions: Readonly<Record<string, CoreResolution>>,
): { core: CoreEngine; fallback: TargetFallback } | null {
  if (!activeId || tag === activeId) return null;
  const core = resolutions[activeId]?.resolved;
  const fallback = core && resolutions[tag]?.ruleTargetFallback?.[core];
  return core && fallback ? { core, fallback } : null;
}

export function targetFallbackText(
  t: Translate,
  { core, fallback }: { core: CoreEngine; fallback: TargetFallback },
): string {
  switch (fallback.kind) {
    case "customConfig":
      return t("routes.target.customConfig");
    case "singBoxOnly":
      return t("routes.target.singBoxOnly", { core });
    case "cantStart":
      return t("routes.target.cantStart", { reason: coreConflictText(t, fallback.conflict) });
  }
}

/**
 * Settings of the rule's target profile that sing-box leaves out when it builds
 * the profile (the backend's `xrayOnlySettings`), when the active profile runs
 * on sing-box and so builds it. Empty on any other core, where the target is
 * built by xray or falls back (see {@link targetFallback}).
 */
export function targetIgnored(
  tag: string,
  activeId: string | null,
  resolutions: Readonly<Record<string, CoreResolution>>,
): XrayOnlySetting[] {
  if (!activeId || tag === activeId) return [];
  if (resolutions[activeId]?.resolved !== "sing-box") return [];
  return resolutions[tag]?.xrayOnlySettings ?? [];
}

function ignoredSettingName(t: Translate, setting: XrayOnlySetting): string {
  switch (setting) {
    case "vlessEncryption":
      return t("routes.target.setting.vlessEncryption");
    case "visionUdp443Flow":
      return t("routes.target.setting.visionUdp443Flow");
    case "kcp":
      return t("routes.target.setting.kcp");
    case "xhttp":
      return t("routes.target.setting.xhttp");
    case "grpcServicePath":
      return t("routes.target.setting.grpcServicePath");
    case "verifyPeerCertName":
      return t("routes.target.setting.verifyPeerCertName");
  }
}

export function targetIgnoredText(
  t: Translate,
  formatters: ReturnType<typeof useFormatters>,
  settings: readonly XrayOnlySetting[],
): string {
  return t("routes.target.ignored", {
    settings: formatters.formatList(settings.map((s) => ignoredSettingName(t, s))),
  });
}

/** {@link targetFallbackText}, else {@link targetIgnoredText}, for a rule target under the current active profile. */
export function useTargetFallbackText(): (tag: string) => string | null {
  const t = useT();
  const formatters = useFormatters();
  const activeId = useAppStore((s) => s.activeId);
  const resolutions = useAppStore((s) => s.coreResolutions);
  return (tag) => {
    const why = targetFallback(tag, activeId, resolutions);
    if (why) return targetFallbackText(t, why);
    const ignored = targetIgnored(tag, activeId, resolutions);
    return ignored.length ? targetIgnoredText(t, formatters, ignored) : null;
  };
}
