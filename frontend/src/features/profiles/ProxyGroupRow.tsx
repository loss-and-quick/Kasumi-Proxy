// ============================================================
// features/profiles/ProxyGroupRow.tsx
// Row representation of a ProxyGroup in the Profiles screen.
// Mirrors ProfileRow: title line, meta line, trailing more_vert.
// ============================================================

import { EngineTag, Icon, Ping } from "../../components";
import type { GroupRuntime, ProxyGroup } from "../../generated/bindings";
import { useT } from "../../i18n";
import {
  getMemberDisplayName,
  getMemberLatency,
  resolveEffectiveMemberKey,
} from "../../lib/proxy-groups";
import { useAppStore } from "../../store/useAppStore";
import { ProfileRowShell, RowTrailingActions } from "./RowShell";

export function ProxyGroupRow({
  group,
  active: activeProp,
  runtime: runtimeProp,
  onUse,
  onEdit,
  onMore,
}: {
  group: ProxyGroup;
  active?: boolean;
  runtime?: GroupRuntime;
  onUse: () => void;
  onEdit?: () => void;
  onMore: () => void;
}) {
  const t = useT();
  const activeTarget = useAppStore((s) => s.activeTarget);
  const storeRuntime = useAppStore((s) => s.groupRuntimes[group.id]);
  const runtime = runtimeProp ?? storeRuntime;
  const testResults = useAppStore((s) => s.testResults);
  const profiles = useAppStore((s) => s.profiles);

  const isActive =
    activeProp ?? (activeTarget?.kind === "proxyGroup" && activeTarget.id === group.id);

  const effectiveKey = resolveEffectiveMemberKey(runtime);
  const effectiveMember = effectiveKey
    ? group.members.find((m) => m.key === effectiveKey)
    : undefined;
  const effectiveMemberName = effectiveMember
    ? getMemberDisplayName(effectiveMember, profiles)
    : undefined;

  const latency = effectiveKey ? getMemberLatency(group, effectiveKey, runtime, testResults) : null;

  const isSubOrigin = group.origin.kind === "subscription";

  return (
    <ProfileRowShell
      active={isActive}
      bodyPadding="12px 4px 12px 14px"
      onClick={onUse}
      endSlot={
        latency != null && (
          <div style={{ flex: "0 0 auto", paddingLeft: 8 }}>
            <Ping value={latency} />
          </div>
        )
      }
      trailing={
        <RowTrailingActions
          onEdit={isSubOrigin ? undefined : onEdit}
          onMore={onMore}
          editTitle={t("profiles.row.edit")}
          moreTitle={t("profiles.row.more")}
        />
      }
    >
      <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
        <span
          className="truncate"
          style={{
            fontSize: 14.5,
            fontWeight: 600,
            color: isActive ? "var(--on-primary-container)" : "var(--on-surface)",
          }}
        >
          {group.name}
        </span>
        {isActive && (
          <Icon
            name="check_circle"
            style={{ fontSize: 16, color: "var(--primary)", flex: "0 0 auto" }}
          />
        )}
      </div>
      <div style={{ display: "flex", alignItems: "center", gap: 7, marginTop: 6 }}>
        <span className={`tag ${group.mode === "autoLatency" ? "mode-auto" : "mode-manual"}`}>
          {group.mode === "autoLatency" ? t("proxyGroups.mode.auto") : t("proxyGroups.mode.manual")}
        </span>
        <EngineTag engine={group.engine} />
        {isSubOrigin && (
          <span className="tag tag-json">{t("proxyGroups.origin.subscription")}</span>
        )}
        <span
          className="mono truncate"
          dir="ltr"
          style={{
            fontSize: 11.5,
            color: isActive ? "var(--on-primary-container-variant)" : "var(--on-surface-variant)",
            flex: 1,
          }}
        >
          {t("proxyGroups.memberCount", { count: group.members.length })}
          {effectiveMemberName ? ` · → ${effectiveMemberName}` : ""}
        </span>
      </div>
    </ProfileRowShell>
  );
}
