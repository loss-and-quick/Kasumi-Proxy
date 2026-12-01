// ============================================================
// src/lib/useTraySync.ts
// Keeps the native tray in sync with the UI. Pushes the recent-profile quick-switch
// list, the routing-mode radio state + localized labels to Rust (`update_tray`), and
// separately pushes a live tooltip + state icon (`set_tray_status`) on every status
// tick. Menu clicks come back as `tray-action` events and are routed to the store.
// Desktop-only — a no-op in the Android / browser shells.
// ============================================================

import { useEffect } from "react";
import { profileRefText, useProfileLabels } from "../features/profiles/labels";
import { commands, events } from "../generated/bindings";
import { ROUTING_MODE_OPTS } from "../generated/defaults";
import { useT } from "../i18n";
import { isServiceUp } from "../lib/bridge";
import { formatRate } from "../lib/format";
import { useAppStore } from "../store/useAppStore";

function isTauri(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

// service.state -> the same label key the Overview header shows.
function stateLabelKey(state: string) {
  switch (state) {
    case "connected":
      return "overview.running" as const;
    case "noInternet":
      return "overview.noInternet" as const;
    case "connecting":
      return "overview.connecting" as const;
    case "failed":
      return "overview.failed" as const;
    default:
      return "overview.stopped" as const;
  }
}

export function useTraySync(): void {
  const t = useT();
  const profiles = useAppStore((s) => s.profiles);
  const proxyGroups = useAppStore((s) => s.proxyGroups);
  const labels = useProfileLabels();
  const activeTarget = useAppStore((s) => s.activeTarget);
  const recentTargets = useAppStore((s) => s.recentTargets);
  const service = useAppStore((s) => s.service);
  const uploadRate = useAppStore((s) => s.uploadRate);
  const downloadRate = useAppStore((s) => s.downloadRate);
  const testResults = useAppStore((s) => s.testResults);
  const routingMode = useAppStore((s) => s.settings.routingMode);
  const setActiveTarget = useAppStore((s) => s.setActiveTarget);
  const setSetting = useAppStore((s) => s.setSetting);
  const toggleService = useAppStore((s) => s.toggleService);
  const restart = useAppStore((s) => s.restart);

  const running = isServiceUp(service.state);
  const connected = service.state === "connected";

  // Rebuild the menu whenever the quick-switch list, active profile, per-profile
  // ping, routing mode, service state, or language changes.
  useEffect(() => {
    if (!isTauri()) return;
    const targets = recentTargets.length ? recentTargets : activeTarget ? [activeTarget] : [];
    const items = targets.flatMap((target) => {
      if (target.kind === "profile") {
        const p = profiles.find((x) => x.meta.id === target.id);
        if (!p) return [];
        const name = profileRefText(labels, p.meta.id, p.meta.id);
        const ping = testResults[p.meta.id]?.ping;
        return [
          {
            id: p.meta.id,
            name: ping != null && ping >= 0 ? `${name} · ${ping} ms` : name,
            active: activeTarget?.kind === "profile" && activeTarget.id === p.meta.id,
          },
        ];
      }
      const g = proxyGroups.find((x) => x.id === target.id);
      if (!g) return [];
      const modeBadge = g.mode === "autoLatency" ? t("tray.modeAuto") : t("tray.modeManual");
      return [
        {
          id: g.id,
          name: `${g.name} [${modeBadge}]`,
          active: activeTarget?.kind === "proxyGroup" && activeTarget.id === g.id,
        },
      ];
    });
    void commands.updateTray(
      items,
      {
        show: t("tray.show"),
        quit: t("tray.quit"),
        start: t("overview.start"),
        stop: t("overview.stop"),
        restart: t("overview.restart"),
        recent: t("tray.recent"),
        routing: t("settings.routingMode"),
        routingGlobal: t("settings.routingGlobal"),
        routingCustom: t("settings.routingCustom"),
        routingRules: t("settings.routingRulesEditor"),
      },
      running,
      connected,
      routingMode,
    );
  }, [
    profiles,
    proxyGroups,
    labels,
    activeTarget,
    recentTargets,
    testResults,
    routingMode,
    running,
    connected,
    t,
  ]);

  // Push a live tooltip + state icon on every status tick (cheap — no menu rebuild).
  useEffect(() => {
    if (!isTauri()) return;
    let activeName: string | null = null;
    if (activeTarget?.kind === "profile") {
      const active = profiles.find((p) => p.meta.id === activeTarget.id);
      activeName = active ? active.meta.remarks || active.meta.id : null;
    } else if (activeTarget?.kind === "proxyGroup") {
      const group = proxyGroups.find((g) => g.id === activeTarget.id);
      activeName = group ? group.name : null;
    }
    const stateLabel = t(stateLabelKey(service.state));
    let tooltip = `Kasumi Proxy — ${stateLabel}`;
    if (activeName) tooltip += ` · ${activeName}`;
    if (running) tooltip += `\n↓ ${formatRate(downloadRate)}  ↑ ${formatRate(uploadRate)}`;
    // The routing submenu writes a setting the running core won't pick up on its own,
    // so the tooltip carries the same restart cue the Overview banner shows.
    if (running && service.pendingRestart) tooltip += `\n${t("overview.pendingRestart")}`;
    void commands.setTrayStatus(tooltip, service.state);
  }, [service, uploadRate, downloadRate, activeTarget, profiles, proxyGroups, running, t]);

  // Route native menu clicks back to the store.
  useEffect(() => {
    if (!isTauri()) return;
    const pending = events.trayAction.listen((e) => {
      const action = e.payload;
      if (action === "start" || action === "stop") void toggleService();
      else if (action === "restart") void restart();
      else if (action.startsWith("activate:")) {
        const id = action.slice("activate:".length);
        const isGroup = proxyGroups.some((g) => g.id === id);
        void setActiveTarget(isGroup ? { kind: "proxyGroup", id } : { kind: "profile", id });
      } else if (action.startsWith("routing:")) {
        const mode = ROUTING_MODE_OPTS.find((m) => m === action.slice("routing:".length));
        if (mode) void setSetting("routingMode", mode);
      }
    });
    return () => void pending.then((un) => un()).catch(() => {});
  }, [toggleService, restart, setActiveTarget, setSetting, proxyGroups]);
}
