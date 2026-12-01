import type {
  Profile,
  ProxyGroupMemberIncompatibilityReason,
  ResolvedProxyGroupMembers,
} from "../../generated/bindings";
import { useFormatters, useT } from "../../i18n";

function reasonText(
  reason: ProxyGroupMemberIncompatibilityReason,
  engine: "xray" | "sing-box",
  t: ReturnType<typeof useT>,
): string {
  switch (reason) {
    case "customMultiOutbound":
      return t("proxyGroups.editor.customMultiOutbound");
    case "forcedCoreMismatch":
      return t("proxyGroups.editor.forcedCoreMismatch", { engine });
    case "coreConflict":
      return t("proxyGroups.editor.coreConflict");
    case "singBoxUnsupported":
      return t("proxyGroups.editor.singBoxUnsupported");
    case "engineMismatch":
      return t("proxyGroups.editor.incompatible", { engine });
  }
}

export function ProxyGroupResolutionNotice({
  resolution,
  profiles,
  engine,
  limit,
}: {
  resolution: ResolvedProxyGroupMembers | null;
  profiles: readonly Profile[];
  engine: "xray" | "sing-box";
  limit: number;
}) {
  const t = useT();
  const { formatList } = useFormatters();
  if (!resolution) return null;
  const exclusions = resolution.excluded.map(({ profileId, reason }) => {
    const profile = profiles.find((item) => item.meta.id === profileId);
    return `${profile?.meta.remarks || profileId}: ${reasonText(reason, engine, t)}`;
  });
  return (
    <>
      {exclusions.length > 0 && (
        <div className="hint warn">
          {t("proxyGroups.sheet.excludedHint", { count: exclusions.length })}{" "}
          {formatList(exclusions)}
        </div>
      )}
      {resolution.truncated && (
        <div className="hint warn">{t("proxyGroups.sheet.memberLimitReached", { limit })}</div>
      )}
    </>
  );
}
