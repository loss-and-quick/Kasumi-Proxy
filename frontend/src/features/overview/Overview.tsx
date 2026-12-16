// ============================================================
// features/overview/Overview.tsx
// Operational dashboard — first screen users see.
// ============================================================

import { useEffect, useRef, useState } from "react";
import {
  AppBar,
  Btn,
  Card,
  EngineTag,
  Icon,
  IconBtn,
  ProtoTag,
  pingLabel,
  SectionLabel,
  Spinner,
} from "../../components";
import { useT } from "../../i18n";
import { isServiceUp } from "../../lib/bridge";
import { coreConflictText } from "../../lib/core-conflict";
import { formatRate, formatUptime } from "../../lib/format";
import { profileEndpointLabel } from "../../lib/profile-utils";
import { useAppStore } from "../../store/useAppStore";
import { askRemoveUnreachable } from "../profiles/confirmations";
import { PingActionsSheet } from "../profiles/PingActionsSheet";
import { useProfilesView } from "../profiles/viewState";
import { routeName } from "../routes/labels";
import { openRoute } from "../routes/viewState";

const PORT_LABEL = {
  socks: "settings.socks",
  http: "settings.http",
  pac: "settings.pac",
  force: "settings.portForce",
} as const;

/** Tapping the active proxy group opens Profiles on its proxy-groups
 *  section (the picked ordinary group underneath is kept), not just on
 *  whatever section was showing last. */
export function openActiveProxyGroup(onNavigate: () => void) {
  useProfilesView.getState().setSection("proxyGroups");
  onNavigate();
}

/** Which readiness notice (if any) the header shows: the checking/failed
 *  affordances belong to whatever target is saved — a profile or a proxy
 *  group — while the core is down and no action is in flight. */
export function readinessNoticeKind(args: {
  activeId: string | null;
  hasActiveGroup: boolean;
  checking: boolean;
  failed: boolean;
  up: boolean;
  busy: boolean;
}): "checking" | "failed" | null {
  if (args.up || args.busy) return null;
  if (!args.activeId && !args.hasActiveGroup) return null;
  if (args.checking) return "checking";
  if (args.failed) return "failed";
  return null;
}

export default function Overview({
  onNavigate,
  onOpenLogs,
  onOpenBackup,
}: {
  onNavigate: (screen: "overview" | "profiles" | "subs" | "settings") => void;
  onOpenLogs: () => void;
  onOpenBackup: () => void;
}) {
  const profiles = useAppStore((s) => s.profiles);
  const groups = useAppStore((s) => s.groups);
  const subs = useAppStore((s) => s.subscriptions);
  const service = useAppStore((s) => s.service);
  const downloadRate = useAppStore((s) => s.downloadRate);
  const uploadRate = useAppStore((s) => s.uploadRate);
  const activeId = useAppStore((s) => s.activeId);
  const activePing = useAppStore((s) =>
    activeId ? (s.testResults[activeId]?.ping ?? null) : null,
  );
  const settings = useAppStore((s) => s.settings);
  const busy = useAppStore((s) => s.busy);
  const toggleService = useAppStore((s) => s.toggleService);
  const restart = useAppStore((s) => s.restart);
  const testAll = useAppStore((s) => s.testAll);
  const pinging = useAppStore((s) => s.pinging);
  const probeActive = useAppStore((s) => s.probeActive);
  const speedTesting = useAppStore((s) => s.speedTesting);
  const removeUnreachable = useAppStore((s) => s.removeUnreachable);
  const selectBest = useAppStore((s) => s.selectBest);
  const [pingSheetOpen, setPingSheetOpen] = useState(false);
  const updateAllSubs = useAppStore((s) => s.updateAllSubs);
  const t = useT();

  const recentActivity = useAppStore((s) => s.recentActivity);
  const [, setTick] = useState(0);
  const tickRef = useRef<ReturnType<typeof setInterval> | null>(null);

  // Re-render every 30 s so relative timestamps stay fresh
  useEffect(() => {
    tickRef.current = setInterval(() => setTick((n) => n + 1), 30_000);
    return () => {
      if (tickRef.current) clearInterval(tickRef.current);
    };
  }, []);

  const active = profiles.find((p) => p.meta.id === activeId);
  const routes = useAppStore((s) => s.routes);
  const activeRouteId = useAppStore((s) =>
    activeId ? s.routeAssignments[activeId]?.routeId : undefined,
  );
  const readinessReport = useAppStore((s) => s.readinessReport);
  const readinessChecking = useAppStore((s) => s.readinessChecking);
  const readinessFailed = useAppStore((s) => s.readinessFailed);
  const refreshReadiness = useAppStore((s) => s.refreshReadiness);
  // Backend-resolved core of the active profile (`resolveCores` cache in the store).
  const resolvedCore = useAppStore((s) =>
    activeId ? (s.coreResolutions[activeId]?.resolved ?? null) : null,
  );
  const activeTarget = useAppStore((s) => s.activeTarget);
  const proxyGroups = useAppStore((s) => s.proxyGroups) ?? [];
  const activeGroup =
    activeTarget?.kind === "proxyGroup"
      ? proxyGroups.find((g) => g.id === activeTarget.id)
      : undefined;
  const activeGroupRuntime = useAppStore((s) =>
    activeTarget?.kind === "proxyGroup"
      ? s.service.proxyGroups?.find((g) => g.groupId === activeTarget.id)
      : undefined,
  );
  const activeGroupMemberName = (() => {
    if (!activeGroup || !activeGroupRuntime) return null;
    const key = activeGroupRuntime.effectiveMemberKey;
    // A structural edit can drop the effective member from the saved group
    // while the core keeps running it until restart; the key itself stays
    // visible rather than hiding a member the core is proven to run.
    return key ? (activeGroup.members.find((m) => m.key === key)?.identity.remarks ?? key) : null;
  })();
  const ready = Boolean(
    readinessReport?.ok &&
      (activeId
        ? readinessReport.profileId == null || readinessReport.profileId === activeId
        : activeGroup != null && readinessReport.profileId == null),
  );
  const readinessNotice = readinessNoticeKind({
    activeId,
    hasActiveGroup: activeGroup != null,
    checking: readinessChecking,
    failed: readinessFailed,
    up: isServiceUp(service.state),
    busy,
  });
  const missingAssets =
    readinessReport?.issues.find((i) => i.kind === "missingGeoAssets")?.assets ?? [];
  const needsAssets = missingAssets.length > 0;
  const portClash = readinessReport?.issues.find((i) => i.kind === "portCollision");
  const coreConflictIssue = readinessReport?.issues.find((i) => i.kind === "coreConflict");
  const coreConflict =
    coreConflictIssue?.kind === "coreConflict" ? coreConflictIssue.conflict : null;
  const configError = readinessReport?.issues.find((i) => i.kind === "configError")?.message;

  // Only worth a line when rules are on and there is more than one route to be on.
  const activeRoute =
    settings.routingMode === "rules" && routes.length > 1 && activeRouteId
      ? routes.find((r) => r.id === activeRouteId)
      : undefined;
  const enabledSubs = subs.filter((s) => s.enabled).length;
  const connected = service.state === "connected";
  const noInternet = service.state === "noInternet";
  const failed = service.state === "failed";
  const starting = busy && service.state === "connecting";
  const connecting = service.state === "connecting" || busy;
  const up = isServiceUp(service.state); // core is up: connecting | connected | noInternet
  // The core runs and no action of ours is in flight: it can be stopped or restarted,
  // also while its first connectivity check is still pending.
  const stoppable = up && !busy;
  const warn = (connecting || noInternet) && !connected; // amber tone
  const stateLabel = connected
    ? t("overview.running")
    : noInternet
      ? t("overview.noInternet")
      : starting
        ? t("overview.starting")
        : connecting
          ? t("overview.connecting")
          : failed
            ? t("overview.failed")
            : t("overview.stopped");
  const actionLabel = stoppable
    ? t("overview.stop")
    : starting
      ? t("overview.starting_btn")
      : connecting
        ? t("overview.connecting_btn")
        : t("overview.start");
  const coreSummary =
    up && service.core ? service.core : (resolvedCore ?? service.core ?? t("common.xrayCore"));

  const now = Date.now();
  const relTime = (at: number): string => {
    const sec = Math.floor((now - at) / 1000);
    if (sec < 60) return t("time.now");
    const min = Math.floor(sec / 60);
    if (min < 60) return t("time.ago", { n: min, unit: t("time.unit.m") });
    const hr = Math.floor(min / 60);
    return t("time.ago", { n: hr, unit: t("time.unit.h") });
  };

  return (
    <div className="app-region screen-enter">
      <AppBar
        large
        title={t("overview.title")}
        subtitle={t("overview.subtitle")}
        actions={<IconBtn name="description" title={t("overview.logs")} onClick={onOpenLogs} />}
      />
      <div className="scroll">
        <Card className="tonal" style={{ padding: 0, overflow: "hidden", borderRadius: 24 }}>
          <div
            style={{
              padding: "20px 20px 18px",
              background: connected
                ? "radial-gradient(120% 130% at 100% 0%, var(--running-accent), transparent 60%)"
                : warn
                  ? "radial-gradient(120% 130% at 100% 0%, var(--warn-accent), transparent 60%)"
                  : "transparent",
              transition: "background 0.4s",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 9, marginBottom: 16 }}>
              <span className={`state-dot ${connected ? "run" : warn ? "connecting" : "stop"}`} />
              <span
                style={{
                  fontSize: 13,
                  fontWeight: 700,
                  letterSpacing: 0.4,
                  textTransform: "uppercase",
                  color: connected
                    ? "var(--running)"
                    : warn
                      ? "var(--warn)"
                      : "var(--on-surface-faint)",
                }}
              >
                {stateLabel}
              </span>
              <div
                style={{
                  marginLeft: "auto",
                  display: "flex",
                  alignItems: "center",
                  gap: 8,
                  minWidth: 0,
                }}
              >
                <span
                  className="mono"
                  style={{ fontSize: 11.5, color: "var(--on-surface-variant)" }}
                >
                  {coreSummary}
                </span>
              </div>
            </div>

            {active ? (
              <button
                type="button"
                className="btn-reset"
                onClick={() => {
                  useProfilesView.getState().requestLocate(active.meta.id);
                  onNavigate("profiles");
                }}
              >
                <div style={{ fontSize: 22, fontWeight: 600, lineHeight: 1.2 }}>
                  {active.meta.remarks}
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 8, marginTop: 6 }}>
                  <ProtoTag protocol={active.protocol} />
                  {/* While running show the engine that actually runs (PID truth
                      from status); resolveCore is only the intent for next start. */}
                  <EngineTag engine={(up && service.engine) || resolvedCore || "xray"} />
                  <span
                    className="mono truncate"
                    style={{ fontSize: 12.5, color: "var(--on-surface-variant)" }}
                  >
                    {profileEndpointLabel(active)}
                  </span>
                </div>
              </button>
            ) : null}
            {!active && activeGroup && (
              <button
                type="button"
                className="btn-reset"
                onClick={() => openActiveProxyGroup(() => onNavigate("profiles"))}
              >
                <div style={{ fontSize: 22, fontWeight: 600, lineHeight: 1.2 }}>
                  {activeGroup.name}
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 8, marginTop: 6 }}>
                  <EngineTag engine={activeGroup.engine} />
                  <span
                    className="mono truncate"
                    style={{ fontSize: 12.5, color: "var(--on-surface-variant)" }}
                  >
                    {t(
                      activeGroup.mode === "manual"
                        ? "proxyGroups.mode.manual"
                        : "proxyGroups.mode.auto",
                    )}
                    {activeGroupMemberName &&
                      ` · ${t("proxyGroups.member.effective")}: ${activeGroupMemberName}`}
                  </span>
                </div>
              </button>
            )}
            {active && activeRoute && (
              <button
                type="button"
                className="route-link"
                onClick={() => openRoute(activeRoute.id)}
                title={t("overview.routeOpen")}
              >
                <Icon name="alt_route" />
                {t("overview.route", { route: routeName(activeRoute, t) })}
                <Icon name="chevron_right" />
              </button>
            )}
            {active || activeGroup ? null : (
              // Start stays disabled without a target, so this is the way forward.
              <button
                type="button"
                className="btn-reset"
                onClick={() => onNavigate("profiles")}
                style={{ display: "flex", alignItems: "center", gap: 6 }}
              >
                <span style={{ fontSize: 17, color: "var(--on-surface-variant)" }}>
                  {t("overview.noActiveProfile")}
                </span>
                <span
                  style={{
                    display: "inline-flex",
                    alignItems: "center",
                    fontSize: 14,
                    fontWeight: 600,
                    color: "var(--primary)",
                  }}
                >
                  {profiles.length ? t("overview.pickProfile") : t("overview.addProfile")}
                  <Icon name="chevron_right" style={{ fontSize: 18 }} />
                </span>
              </button>
            )}

            <div style={{ display: "flex", gap: 22, marginTop: 18, flexWrap: "wrap" }}>
              <Stat
                icon="south"
                label={t("overview.download")}
                value={up ? formatRate(downloadRate) : formatRate(0)}
                color="var(--running)"
              />
              <Stat
                icon="north"
                label={t("overview.upload")}
                value={up ? formatRate(uploadRate) : formatRate(0)}
                color="var(--primary)"
              />
              <Stat
                icon="schedule"
                label={t("overview.uptime")}
                value={up ? formatUptime(service.uptimeSec) : "—"}
              />
              <Stat
                icon="bolt"
                label={t("overview.ping")}
                value={active ? pingLabel(activePing) : "—"}
                color={active && activePing != null && activePing < 0 ? "var(--error)" : undefined}
                // Tap = check the running connection now (through the live core).
                onClick={up && activeId ? probeActive : undefined}
                busy={activeId != null && pinging.has(activeId)}
                actionLabel={t("overview.pingRefresh")}
              />
            </div>
          </div>

          <div
            style={{ display: "flex", gap: 10, padding: "0 16px 16px", flexDirection: "column" }}
          >
            {up && service.pendingRestart && (
              <div style={{ display: "flex", alignItems: "center", gap: 8, paddingBottom: 4 }}>
                <Icon name="restart_alt" style={{ fontSize: 18, color: "var(--warn)" }} />
                <span style={{ flex: 1, minWidth: 0, fontSize: 13, color: "var(--warn)" }}>
                  {t("overview.pendingRestart")}
                </span>
              </div>
            )}
            {up && activeGroupRuntime?.error && (
              <div style={{ display: "flex", alignItems: "center", gap: 8, paddingBottom: 4 }}>
                <Icon name="warning" style={{ fontSize: 18, color: "var(--error)" }} />
                <span style={{ flex: 1, minWidth: 0, fontSize: 13, color: "var(--error)" }}>
                  {t("proxyGroups.member.switchFailed", { error: activeGroupRuntime.error })}
                </span>
              </div>
            )}
            {needsAssets && !up && (
              <div style={{ display: "flex", alignItems: "center", gap: 8, paddingBottom: 4 }}>
                <span style={{ flex: 1, minWidth: 0, fontSize: 13, color: "var(--error)" }}>
                  {t("overview.needsAssets")}
                </span>
                {/* The files are downloaded on the Resources page. */}
                <Btn
                  variant="tonal"
                  sm
                  icon="download"
                  onClick={() => {
                    window.location.hash = "settings/resources";
                  }}
                >
                  {t("overview.openResources")}
                </Btn>
              </div>
            )}
            {portClash && !up && (
              <div style={{ display: "flex", alignItems: "center", gap: 8, paddingBottom: 4 }}>
                <span style={{ flex: 1, minWidth: 0, fontSize: 13, color: "var(--error)" }}>
                  {t("settings.portCollision", {
                    port: portClash.port,
                    first: t(PORT_LABEL[portClash.first]),
                    second: t(PORT_LABEL[portClash.second]),
                  })}
                </span>
                <Btn variant="tonal" sm icon="refresh" onClick={() => refreshReadiness()}>
                  {t("common.retry")}
                </Btn>
                <Btn
                  variant="tonal"
                  sm
                  onClick={() => {
                    window.location.hash = "settings";
                  }}
                >
                  {t("settings.title")}
                </Btn>
              </div>
            )}
            {service?.stateError && (
              <div style={{ display: "flex", alignItems: "center", gap: 8, paddingBottom: 4 }}>
                <span style={{ flex: 1, minWidth: 0, fontSize: 13, color: "var(--error)" }}>
                  {/* The code, not the text, is what support and the log share. */}
                  {t("overview.stateUnreadable")} ({service.stateError.code})
                </span>
              </div>
            )}
            {coreConflict && !up && (
              <div style={{ display: "flex", alignItems: "center", gap: 8, paddingBottom: 4 }}>
                <span style={{ flex: 1, minWidth: 0, fontSize: 13, color: "var(--error)" }}>
                  {coreConflictText(t, coreConflict)}
                </span>
              </div>
            )}
            {configError && !up && (
              <div style={{ display: "flex", alignItems: "center", gap: 8, paddingBottom: 4 }}>
                <span style={{ flex: 1, minWidth: 0, fontSize: 13, color: "var(--error)" }}>
                  {configError}
                </span>
              </div>
            )}
            {readinessNotice === "checking" && (
              <div style={{ display: "flex", alignItems: "center", gap: 8, paddingBottom: 4 }}>
                <span style={{ flex: 1, minWidth: 0, fontSize: 13, color: "var(--muted)" }}>
                  {t("settings.updateChecking")}
                </span>
              </div>
            )}
            {readinessNotice === "failed" && (
              <div style={{ display: "flex", alignItems: "center", gap: 8, paddingBottom: 4 }}>
                <span style={{ flex: 1, minWidth: 0, fontSize: 13, color: "var(--error)" }}>
                  {t("overview.failed")}
                </span>
                <Btn variant="tonal" sm icon="refresh" onClick={() => refreshReadiness()}>
                  {t("common.retry")}
                </Btn>
              </div>
            )}
            <div className="primary-actions" style={{ display: "flex", gap: 10 }}>
              <Btn
                variant={stoppable ? "error" : "filled"}
                onClick={toggleService}
                disabled={busy || (!up && !ready)}
                style={{
                  flex: 2,
                  height: 52,
                  fontSize: 15,
                  ...(stoppable
                    ? {}
                    : { background: "var(--running)", color: "var(--on-running)" }),
                }}
              >
                <Icon
                  name={stoppable ? "stop" : connecting ? "autorenew" : "play_arrow"}
                  className={connecting && !stoppable ? "spin" : ""}
                />
                {actionLabel}
              </Btn>
              <Btn
                variant="tonal"
                onClick={restart}
                disabled={!stoppable}
                style={{
                  flex: 1,
                  height: 52,
                  ...(up && service.pendingRestart
                    ? {
                        background: "var(--warn-container)",
                        color: "var(--on-warn-container)",
                      }
                    : {}),
                }}
              >
                <Icon name="restart_alt" /> {t("overview.restart")}
              </Btn>
            </div>
          </div>
        </Card>

        <div className="counter-grid">
          <Counter
            n={profiles.length}
            label={t("overview.profilesCounter")}
            icon="dns"
            onClick={() => onNavigate("profiles")}
          />
          <Counter
            n={groups.length}
            label={t("overview.groupsCounter")}
            icon="folder"
            onClick={() => onNavigate("profiles")}
          />
          <Counter
            n={enabledSubs}
            label={t("overview.subsCounter")}
            icon="cloud_sync"
            onClick={() => onNavigate("subs")}
          />
        </div>

        <SectionLabel>{t("overview.quickActions")}</SectionLabel>
        <div className="quick-grid">
          <QuickAction
            icon="dns"
            label={t("overview.openProfiles")}
            onClick={() => onNavigate("profiles")}
          />
          <QuickAction
            icon="cloud_sync"
            label={t("overview.updateAllSubs")}
            onClick={updateAllSubs}
          />
          <QuickAction
            icon="speed"
            label={t("overview.pingAll")}
            onClick={() => setPingSheetOpen(true)}
          />
          <QuickAction icon="backup" label={t("overview.backupRestore")} onClick={onOpenBackup} />
        </div>
        <PingActionsSheet
          open={pingSheetOpen}
          onClose={() => setPingSheetOpen(false)}
          pinging={pinging.size > 0}
          speedTesting={speedTesting.size > 0}
          onTestAll={(kind) => {
            void testAll(kind);
            setPingSheetOpen(false);
          }}
          onDeleteUnreachable={() => {
            setPingSheetOpen(false);
            void askRemoveUnreachable().then((ok) => {
              if (ok) void removeUnreachable();
            });
          }}
          onSelectBest={() => {
            selectBest();
            setPingSheetOpen(false);
          }}
        />

        {/* A heading over nothing reads as broken; it shows up with the first event. */}
        {recentActivity.length > 0 && <SectionLabel>{t("overview.recentActivity")}</SectionLabel>}
        {recentActivity.length > 0 && (
          <Card style={{ padding: "4px 14px" }}>
            {recentActivity.map((l) => (
              <div key={`${l.at}-${l.text}`} className="list-row" style={{ cursor: "default" }}>
                <div className="lr-icon" style={{ background: "transparent", width: 30 }}>
                  <Icon
                    name={l.icon}
                    style={{ fontSize: 19, color: l.color || "var(--on-surface-variant)" }}
                  />
                </div>
                <div className="lr-main">
                  <div className="lr-title" style={{ fontSize: 13.5, fontWeight: 400 }}>
                    {l.text}
                  </div>
                </div>
                <span className="mono" style={{ fontSize: 11, color: "var(--on-surface-faint)" }}>
                  {relTime(l.at)}
                </span>
              </div>
            ))}
          </Card>
        )}
        <div style={{ height: 8 }} />
      </div>
    </div>
  );
}

function Stat({
  icon,
  label,
  value,
  color,
  onClick,
  busy,
  actionLabel,
}: {
  icon: string;
  label: string;
  value: string;
  color?: string;
  /** Makes the stat a button (e.g. re-measure the ping). */
  onClick?: () => void;
  /** Shows a spinner in place of the value while the action runs. */
  busy?: boolean;
  actionLabel?: string;
}) {
  const body = (
    <>
      <div
        style={{
          display: "flex",
          alignItems: "center",
          gap: 4,
          color: "var(--on-surface-faint)",
          fontSize: 11,
          fontWeight: 600,
          letterSpacing: 0.3,
          textTransform: "uppercase",
        }}
      >
        <Icon name={icon} style={{ fontSize: 14, color: color || "var(--on-surface-faint)" }} />
        {label}
        {onClick && <Icon name="refresh" style={{ fontSize: 13 }} />}
      </div>
      <div
        className="mono"
        style={{
          fontSize: 15,
          fontWeight: 600,
          marginTop: 3,
          whiteSpace: "nowrap",
          color,
          minHeight: 20,
          display: "flex",
          alignItems: "center",
        }}
      >
        {busy ? <Spinner /> : value}
      </div>
    </>
  );
  return onClick ? (
    <button
      type="button"
      className="btn-reset"
      onClick={onClick}
      disabled={busy}
      aria-label={actionLabel}
      title={actionLabel}
    >
      {body}
    </button>
  ) : (
    <div>{body}</div>
  );
}

function Counter({
  n,
  label,
  icon,
  onClick,
}: {
  n: number;
  label: string;
  icon: string;
  onClick: () => void;
}) {
  return (
    <Card onClick={onClick} style={{ cursor: "pointer", padding: 14, textAlign: "left" }}>
      <Icon name={icon} style={{ fontSize: 20, color: "var(--primary)" }} />
      <div style={{ fontSize: 26, fontWeight: 700, marginTop: 6, lineHeight: 1 }}>{n}</div>
      <div
        style={{
          fontSize: 12,
          color: "var(--on-surface-variant)",
          marginTop: 3,
          overflowWrap: "anywhere",
        }}
      >
        {label}
      </div>
    </Card>
  );
}

function QuickAction({
  icon,
  label,
  onClick,
}: {
  icon: string;
  label: string;
  onClick: () => void;
}) {
  return (
    <Card
      onClick={onClick}
      style={{ cursor: "pointer", display: "flex", alignItems: "center", gap: 12, padding: 14 }}
    >
      <div
        style={{
          width: 38,
          height: 38,
          borderRadius: 11,
          background: "var(--primary-container)",
          color: "var(--on-primary-container)",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          flex: "0 0 auto",
        }}
      >
        <Icon name={icon} style={{ fontSize: 20 }} />
      </div>
      <span
        style={{
          fontSize: 13,
          fontWeight: 500,
          lineHeight: 1.25,
          minWidth: 0,
          overflowWrap: "anywhere",
        }}
      >
        {label}
      </span>
    </Card>
  );
}
