// ============================================================
// features/profiles/ProxyGroupSheet.tsx
// Member management and status inspection sheet for a ProxyGroup.
// ============================================================

import { useEffect, useMemo, useState } from "react";
import {
  EngineTag,
  Icon,
  IconBtn,
  ListRow,
  Ping,
  Sheet,
  SheetAction,
  Spinner,
} from "../../components";
import type {
  CoreEngine,
  GroupRuntime,
  Profile,
  ProxyGroup,
  ProxyGroupMember,
  ProxyGroupMemberCompatibility,
} from "../../generated/bindings";
import { useT } from "../../i18n";
import { bridge } from "../../lib/bridge-provider";
import {
  getMemberDisplayName,
  getMemberHealth,
  getMemberLatency,
  resolveDesiredMemberKey,
  resolveEffectiveMemberKey,
} from "../../lib/proxy-groups";
import { useAppStore } from "../../store/useAppStore";
import { ProxyGroupResolutionNotice } from "./ProxyGroupResolutionNotice";

export function ProxyGroupSheet({
  group,
  active: activeProp,
  runtime: runtimeProp,
  onClose,
  onEdit,
  onClone,
  onDelete,
}: {
  group: ProxyGroup | null;
  active?: boolean;
  runtime?: GroupRuntime;
  onClose: () => void;
  onEdit?: (group: ProxyGroup) => void;
  onClone?: (group: ProxyGroup) => void;
  onDelete?: (group: ProxyGroup) => void;
}) {
  const t = useT();
  const activeTarget = useAppStore((s) => s.activeTarget);
  const service = useAppStore((s) => s.service);
  const storeRuntime = useAppStore((s) => (group ? s.groupRuntimes[group.id] : undefined));
  const runtime = runtimeProp ?? storeRuntime;
  const testResults = useAppStore((s) => s.testResults);
  const profiles = useAppStore((s) => s.profiles);
  const settings = useAppStore((s) => s.settings);
  const selectGroupMember = useAppStore((s) => s.selectGroupMember);
  const setActiveTarget = useAppStore((s) => s.setActiveTarget);
  const testProfile = useAppStore((s) => s.testProfile);
  const pinging = useAppStore((s) => s.pinging);
  const [selectError, setSelectError] = useState<string | null>(null);
  const [checked, setChecked] = useState<{
    engine: CoreEngine;
    profiles: Profile[];
    results: ProxyGroupMemberCompatibility[] | null;
  } | null>(null);
  const engine = group?.engine;
  const results =
    checked?.engine === engine && checked?.profiles === profiles ? checked.results : null;

  useEffect(() => {
    if (!engine || !profiles.length) return;
    let active = true;
    bridge.validateProxyGroupMembers(engine, profiles).then(
      (results) => {
        if (active) setChecked({ engine, profiles, results });
      },
      () => {
        if (active) setChecked({ engine, profiles, results: null });
      },
    );
    return () => {
      active = false;
    };
  }, [engine, profiles]);

  const compatMap = useMemo(
    () => new Map(results?.map((item) => [item.profileId, item])),
    [results],
  );
  const compatibilityFailed =
    checked?.engine === engine && checked?.profiles === profiles && !results;
  const profileIds = useMemo(() => new Set(profiles.map((profile) => profile.meta.id)), [profiles]);
  const resolutionKey = JSON.stringify([profiles, settings.groupMemberLimit]);
  const [resolution, setResolution] = useState<{
    key: string;
    value: Awaited<ReturnType<typeof bridge.resolveProxyGroupMembers>>;
  } | null>(null);
  const membership = group?.membership;
  const isDynamic = membership?.kind === "folder" || membership?.kind === "subscription";

  useEffect(() => {
    if (!group || !isDynamic) {
      setResolution(null);
      return;
    }
    let active = true;
    bridge.resolveProxyGroupMembers(group).then(
      (result) => {
        if (active) setResolution({ key: resolutionKey, value: result });
      },
      () => {
        if (active) setResolution(null);
      },
    );
    return () => {
      active = false;
    };
  }, [group, isDynamic, resolutionKey]);

  if (!group) return null;
  const resolved = resolution?.key === resolutionKey ? resolution.value : null;
  const displayMembers = isDynamic && resolved ? resolved.members : group.members;

  const isActive =
    activeProp ?? (activeTarget?.kind === "proxyGroup" && activeTarget.id === group.id);
  const isAuto = group.mode === "autoLatency";
  const isSubOrigin = group.origin.kind === "subscription";

  const effectiveKey = resolveEffectiveMemberKey(runtime);
  const desiredKey = resolveDesiredMemberKey(group, runtime);
  const probeInterval = settings.groupProbeIntervalSecs ?? 180;
  const limit = Math.max(2, settings.groupMemberLimit ?? 256);

  async function handleSelectMember(member: ProxyGroupMember, isDisabled: boolean) {
    if (!group || isAuto || !member.profileId || isDisabled) return;
    setSelectError(null);
    try {
      await selectGroupMember(group.id, member.key);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      setSelectError(msg);
    }
  }

  return (
    <Sheet open={!!group} title={group.name} onClose={onClose}>
      <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
        {/* Header badges */}
        <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
          <span
            className="chip"
            style={{
              padding: "2px 8px",
              borderRadius: 4,
              background: "var(--primary-container)",
              color: "var(--on-primary-container)",
              fontWeight: 600,
              fontSize: 12,
            }}
          >
            {isAuto ? t("proxyGroups.mode.auto") : t("proxyGroups.mode.manual")}
          </span>
          <EngineTag engine={group.engine} />
          <span style={{ fontSize: 13, color: "var(--on-surface-variant)" }}>
            {t("proxyGroups.memberCount", { count: displayMembers.length })}
          </span>
          {isActive && (
            <span
              className="chip"
              style={{
                padding: "2px 8px",
                borderRadius: 4,
                background: "var(--running)",
                color: "var(--on-running)",
                fontSize: 12,
                fontWeight: 600,
              }}
            >
              {t("proxyGroups.sheet.active")}
            </span>
          )}
        </div>

        {/* Subscription read-only banner */}
        {isSubOrigin && (
          <div
            style={{
              padding: "10px 12px",
              borderRadius: 8,
              background: "var(--sc-lowest)",
              border: "1px solid oklch(1 0 0 / 0.08)",
              display: "flex",
              alignItems: "center",
              gap: 10,
              fontSize: 13,
              color: "var(--on-surface-variant)",
            }}
          >
            <Icon name="info" style={{ color: "var(--primary)", flex: "0 0 auto" }} />
            <div style={{ flex: 1 }}>{t("proxyGroups.sheet.subscriptionBanner")}</div>
          </div>
        )}

        {/* Group runtime error banner */}
        {runtime?.error && (
          <div
            style={{
              padding: "10px 12px",
              borderRadius: 8,
              background: "var(--error-container)",
              color: "var(--on-error-container)",
              display: "flex",
              alignItems: "center",
              gap: 10,
              fontSize: 13,
            }}
          >
            <Icon name="error" style={{ flex: "0 0 auto" }} />
            <div style={{ flex: 1 }}>{runtime.error}</div>
          </div>
        )}

        {/* Group stale state banner */}
        {runtime?.stale && (
          <div
            style={{
              padding: "8px 12px",
              borderRadius: 8,
              background: "var(--warn-container)",
              color: "var(--on-warn-container)",
              display: "flex",
              alignItems: "center",
              gap: 8,
              fontSize: 12.5,
            }}
          >
            <Icon name="warning" style={{ flex: "0 0 auto" }} />
            <span>{t("proxyGroups.sheet.status.stale")}</span>
          </div>
        )}

        {/* Member selection error banner */}
        {selectError && (
          <div
            style={{
              padding: "8px 12px",
              borderRadius: 8,
              background: "var(--error-container)",
              color: "var(--on-error-container)",
              display: "flex",
              alignItems: "center",
              gap: 8,
              fontSize: 12.5,
            }}
          >
            <Icon name="error" style={{ flex: "0 0 auto" }} />
            <span>{selectError}</span>
          </div>
        )}

        {isDynamic && (
          <ProxyGroupResolutionNotice
            resolution={resolved}
            profiles={profiles}
            engine={group.engine}
            limit={limit}
          />
        )}

        {/* Auto mode probe info linking to Settings */}
        {isAuto && (
          <button
            type="button"
            className="btn-reset"
            onClick={() => {
              window.location.hash = "settings";
            }}
            style={{
              padding: "8px 12px",
              borderRadius: 8,
              background: "var(--sc-lowest)",
              border: "1px solid oklch(1 0 0 / 0.06)",
              display: "flex",
              alignItems: "center",
              gap: 8,
              fontSize: 12.5,
              color: "var(--on-surface-variant)",
              textAlign: "left",
            }}
          >
            <Icon name="schedule" style={{ fontSize: 16, flex: "0 0 auto" }} />
            <span style={{ flex: 1 }}>
              {t("proxyGroups.sheet.probeSummary", { interval: probeInterval })}
            </span>
            <Icon name="chevron_right" style={{ fontSize: 16, flex: "0 0 auto" }} />
          </button>
        )}

        {/* Member list */}
        <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
          {displayMembers.map((member) => {
            const isUnavailable =
              !member.profileId || (profiles.length > 0 && !profileIds.has(member.profileId));
            const compat = member.profileId ? compatMap.get(member.profileId) : undefined;
            const isIncompatible = compat ? !compat.compatible : false;
            const isDisabled = isUnavailable || isIncompatible || compatibilityFailed;
            const canSelect = !isAuto && !isDisabled && compat?.compatible === true;

            const displayName = getMemberDisplayName(member, profiles);
            const latency = getMemberLatency(group, member.key, runtime, testResults);
            const health = getMemberHealth(runtime, member.key);

            const isEffective = effectiveKey === member.key;
            const isDesired = !isAuto && desiredKey === member.key;
            const isFallback =
              isEffective && !runtime?.stale && desiredKey != null && !isDesired && !isAuto;
            const isMaterialized =
              isActive &&
              service.state !== "stopped" &&
              runtime?.members?.some((item) => item.memberKey === member.key) === true;
            const isApplying =
              !isAuto &&
              isDesired &&
              !isEffective &&
              isMaterialized &&
              !runtime?.error &&
              !runtime?.stale;
            const isBypassed =
              !runtime?.stale && !isAuto && isDesired && !isEffective && effectiveKey != null;
            const isError = !isAuto && isDesired && !isEffective && Boolean(runtime?.error);

            const isPingingThis = member.profileId ? pinging.has(member.profileId) : false;

            const subText = isUnavailable
              ? t("proxyGroups.sheet.memberUnavailable")
              : compatibilityFailed
                ? t("proxyGroups.editor.validationFailed")
                : isIncompatible
                  ? compat?.reason === "forcedCoreMismatch"
                    ? t("proxyGroups.editor.forcedCoreMismatch", { engine: group.engine })
                    : t("proxyGroups.editor.incompatible", { engine: group.engine })
                  : isApplying
                    ? t("proxyGroups.sheet.status.applying")
                    : isBypassed
                      ? t("proxyGroups.sheet.status.fallbackActive")
                      : isError
                        ? runtime?.error
                        : health?.lastError
                          ? health.lastError
                          : `${member.identity.protocol} · ${member.identity.address || "—"}`;

            const iconName = !isAuto
              ? isDesired
                ? "radio_button_checked"
                : "radio_button_unchecked"
              : isEffective
                ? "check_circle"
                : "dns";

            return (
              <ListRow
                key={member.key}
                icon={iconName}
                title={
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <span className="truncate">{displayName}</span>
                    {isEffective && (
                      <span
                        className="chip"
                        style={{
                          fontSize: 11,
                          padding: "1px 6px",
                          borderRadius: 4,
                          background: "var(--primary)",
                          color: "var(--on-primary)",
                          fontWeight: 600,
                        }}
                      >
                        {t(
                          runtime?.stale
                            ? "proxyGroups.sheet.status.lastKnown"
                            : "proxyGroups.sheet.status.current",
                        )}
                      </span>
                    )}
                    {isFallback && (
                      <span
                        className="chip"
                        style={{
                          fontSize: 11,
                          padding: "1px 6px",
                          borderRadius: 4,
                          background: "var(--warn-container)",
                          color: "var(--on-warn-container)",
                          fontWeight: 600,
                        }}
                      >
                        {t("proxyGroups.sheet.status.fallback")}
                      </span>
                    )}
                    {isDesired && !isEffective && (
                      <span
                        className="chip"
                        style={{
                          fontSize: 11,
                          padding: "1px 6px",
                          borderRadius: 4,
                          background: "var(--sc)",
                          color: "var(--on-surface-variant)",
                          fontWeight: 500,
                        }}
                      >
                        {t("proxyGroups.sheet.status.desired")}
                      </span>
                    )}
                    {health?.alive === false && (
                      <span
                        className="chip"
                        style={{
                          fontSize: 11,
                          padding: "1px 6px",
                          borderRadius: 4,
                          background: "var(--error-container)",
                          color: "var(--on-error-container)",
                          fontWeight: 600,
                        }}
                      >
                        {t("proxyGroups.sheet.status.unhealthy")}
                      </span>
                    )}
                  </div>
                }
                sub={subText}
                disabled={isDisabled}
                onClick={canSelect ? () => void handleSelectMember(member, isDisabled) : undefined}
                right={
                  <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                    {latency != null && <Ping value={latency} />}
                    {member.profileId && !isUnavailable && (
                      <div style={{ display: "flex", alignItems: "center", gap: 2 }}>
                        {isPingingThis ? (
                          <Spinner />
                        ) : (
                          <>
                            <IconBtn
                              name="lan"
                              sm
                              title={t("proxyGroups.sheet.tcpPing")}
                              onClick={() => {
                                if (member.profileId) void testProfile(member.profileId, "tcpPing");
                              }}
                            />
                            <IconBtn
                              name="travel_explore"
                              sm
                              title={t("proxyGroups.sheet.realPing")}
                              onClick={() => {
                                if (member.profileId)
                                  void testProfile(member.profileId, "realPing");
                              }}
                            />
                          </>
                        )}
                      </div>
                    )}
                  </div>
                }
              />
            );
          })}
        </div>

        {/* Footer actions */}
        <div className="divider" style={{ margin: "10px 0 4px" }} />
        <div style={{ display: "flex", flexDirection: "column" }}>
          {!isActive ? (
            <SheetAction
              icon="play_arrow"
              label={t("proxyGroups.sheet.activate")}
              onClick={() => {
                void setActiveTarget({ kind: "proxyGroup", id: group.id });
                onClose();
              }}
            />
          ) : (
            <SheetAction icon="check" label={t("proxyGroups.sheet.active")} disabled />
          )}

          {!isSubOrigin && onEdit ? (
            <SheetAction
              icon="edit"
              label={t("proxyGroups.sheet.edit")}
              onClick={() => {
                onEdit(group);
                onClose();
              }}
            />
          ) : isSubOrigin && onClone ? (
            <SheetAction
              icon="content_copy"
              label={t("proxyGroups.sheet.cloneToEdit")}
              onClick={() => {
                onClone(group);
                onClose();
              }}
            />
          ) : null}

          {!isSubOrigin && onDelete && (
            <SheetAction
              icon="delete"
              label={t("proxyGroups.sheet.delete")}
              danger
              onClick={() => {
                onDelete(group);
                onClose();
              }}
            />
          )}
        </div>
      </div>
    </Sheet>
  );
}
