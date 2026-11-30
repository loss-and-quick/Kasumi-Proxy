// ============================================================
// features/routes/labels.ts
// How routes, their outbounds and who they apply to read in the UI.
// ============================================================

import type {
  CoreEngine,
  CoreResolution,
  Group,
  ProxyGroup,
  Route,
  RouteTarget,
  TargetFallback,
  XrayOnlySetting,
} from "../../generated/bindings";
import { type Translate, useFormatters, useT } from "../../i18n";
import { coreConflictText } from "../../lib/core-conflict";
import { isDefaultRoute, routeGroups, routeProfiles, routeTargetToLegacy } from "../../lib/routes";
import { useAppStore } from "../../store/useAppStore";
import { type ProfileLabels, profileLabelText } from "../profiles/labels";

type T = ReturnType<typeof useT>;
type Formatters = ReturnType<typeof useFormatters>;

/** The default route is named in the user's language; others by the user. */
export const routeName = (route: Route, t: T) =>
  isDefaultRoute(route) ? t("routes.default") : route.name;

export function outboundParts(
  target: RouteTarget,
  t: T,
  labels: ProfileLabels,
  proxyGroups: readonly ProxyGroup[],
): { title: string; sub?: string } {
  switch (target.kind) {
    case "active":
      return { title: t("routes.out.proxy") };
    case "direct":
      return { title: t("routes.out.direct") };
    case "block":
      return { title: t("routes.out.block") };
    case "proxyGroup": {
      const group = proxyGroups.find((g) => g.id === target.id);
      if (!group) return { title: t("routes.out.proxy"), sub: t("readiness.groupNotFound") };
      return {
        title: group.name,
        sub: t(group.mode === "autoLatency" ? "proxyGroups.mode.auto" : "proxyGroups.mode.manual"),
      };
    }
    case "profile": {
      const label = labels.get(target.id);
      if (!label) return { title: t("routes.out.proxy"), sub: t("profiles.label.deleted") };
      return { title: label.name, sub: label.detail.join(" · ") || undefined };
    }
  }
}

export function outboundLabel(
  target: RouteTarget,
  t: T,
  labels: ProfileLabels,
  proxyGroups: readonly ProxyGroup[],
): string {
  if (target.kind === "profile") {
    const label = labels.get(target.id);
    return label ? profileLabelText(label) : t("routes.out.deleted");
  }
  const { title, sub } = outboundParts(target, t, labels, proxyGroups);
  return target.kind === "proxyGroup" && !proxyGroups.some((g) => g.id === target.id)
    ? `${title} · ${sub}`
    : title;
}

/** "Everyone else" (plus pinned profiles), or the groups and profiles a route lists. */
export function scopeSummary(
  route: Route,
  t: T,
  formatters: Formatters,
  groups: Group[],
  labels: ProfileLabels,
  proxyGroups: readonly ProxyGroup[] = [],
): string {
  const everyoneElse = isDefaultRoute(route) ? t("routes.scope.everyoneElse") : null;
  const proxyGroupNames = (route.proxyGroups ?? [])
    .map((id) => proxyGroups.find((g) => g.id === id)?.name)
    .filter((name): name is string => !!name);
  const groupNames = routeGroups(route)
    .map((id) => groups.find((g) => g.id === id)?.name)
    .filter((name): name is string => !!name);
  // A deleted profile listed here matches no one, so it isn't named.
  const profileNames = routeProfiles(route)
    .map((id) => labels.get(id))
    .filter((label) => !!label)
    .map(profileLabelText);

  if (!proxyGroupNames.length && !groupNames.length && !profileNames.length) {
    return everyoneElse ?? t("routes.scope.nobody");
  }

  // The default route covers everyone else, plus the profiles pinned to it.
  const parts: string[] = everyoneElse ? [everyoneElse] : [];
  if (proxyGroupNames.length) parts.push(formatters.formatList(proxyGroupNames));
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
  targetOrTag: RouteTarget | string,
  activeId: string | null,
  resolutions: Readonly<Record<string, CoreResolution>>,
): { core: CoreEngine; fallback: TargetFallback } | null {
  const tag = typeof targetOrTag === "object" ? routeTargetToLegacy(targetOrTag) : targetOrTag;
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
  targetOrTag: RouteTarget | string,
  activeId: string | null,
  resolutions: Readonly<Record<string, CoreResolution>>,
): XrayOnlySetting[] {
  const tag = typeof targetOrTag === "object" ? routeTargetToLegacy(targetOrTag) : targetOrTag;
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
export function useTargetFallbackText(): (targetOrTag: RouteTarget | string) => string | null {
  const t = useT();
  const formatters = useFormatters();
  const activeId = useAppStore((s) => s.activeProfileId);
  const resolutions = useAppStore((s) => s.coreResolutions);
  return (targetOrTag) => {
    const why = targetFallback(targetOrTag, activeId, resolutions);
    if (why) return targetFallbackText(t, why);
    const ignored = targetIgnored(targetOrTag, activeId, resolutions);
    return ignored.length ? targetIgnoredText(t, formatters, ignored) : null;
  };
}
