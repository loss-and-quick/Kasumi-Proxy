// ============================================================
// App.tsx
// Store-driven app shell using the prototype-inspired M3 layout.
// Tabs use hash routing; overlays (editor / backup / logs) use
// internal state so the UI remains robust under WebView/file-ish
// contexts.
// ============================================================
import { lazy, Suspense, useEffect, useMemo, useState } from "react";
import { Btn, ConfirmHost, Icon, Toaster } from "./components";
import type { NewProfile } from "./features/editor/Editor";
import Overview from "./features/overview/Overview";
import { useProfilesView } from "./features/profiles/viewState";
import { useT } from "./i18n";
import { isServiceUp } from "./lib/bridge";
import { configureKsuWebUi, hasKsuNativeApi } from "./lib/ksu-webui";
import { useSheetOpen } from "./lib/sheetPresence";
import { quitApp, type StartupProblem, startupProblem, startupProblemText } from "./lib/startup";
import { useIsWide } from "./lib/useIsWide";
import { useTraySync } from "./lib/useTraySync";
import { useAppStore } from "./store/useAppStore";

const Backup = lazy(() => import("./features/backup/Backup"));
const Editor = lazy(() => import("./features/editor/Editor"));
const Logs = lazy(() => import("./features/logs/Logs"));
const Profiles = lazy(() => import("./features/profiles/Profiles"));
const Settings = lazy(() => import("./features/settings/Settings"));
const Subscriptions = lazy(() => import("./features/subscriptions/Subscriptions"));
const AppFilterPage = lazy(() => import("./features/appfilter/AppFilterPage"));

type Tab = "overview" | "profiles" | "subs" | "settings";

function LoadingScreen({ label }: { label: string }) {
  return (
    <div
      className="app-region screen-enter"
      style={{ alignItems: "center", justifyContent: "center" }}
    >
      <div style={{ color: "var(--on-surface-faint)", fontSize: 14 }}>{label}</div>
    </div>
  );
}

function StartupProblemScreen({ problem }: { problem: StartupProblem }) {
  const t = useT();
  const text = startupProblemText(problem, t);
  return (
    <div
      className="app-region screen-enter"
      role="alert"
      style={{
        alignItems: "center",
        justifyContent: "center",
        gap: 16,
        padding: 24,
        textAlign: "center",
      }}
    >
      <Icon name="error" />
      <div style={{ fontSize: 18, fontWeight: 600 }}>{text.title}</div>
      <div style={{ maxWidth: 440, color: "var(--on-surface-variant)", fontSize: 14 }}>
        {text.body}
      </div>
      <div style={{ color: "var(--on-surface-faint)", fontSize: 12 }}>{text.detail}</div>
      <Btn variant="tonal" icon="logout" onClick={() => void quitApp()}>
        {t("tray.quit")}
      </Btn>
    </div>
  );
}

function getInitialTab(): Tab {
  if (typeof window !== "undefined") {
    const hash = window.location.hash.replace("#", "");
    if (hash === "profiles" || hash === "subs") return hash;
    // Settings pages live under "settings/<page>".
    if (hash === "settings" || hash.startsWith("settings/")) return "settings";
  }
  return "overview";
}

export default function App() {
  const hydrate = useAppStore((s) => s.hydrate);
  const hydrated = useAppStore((s) => s.hydrated);
  const hydrateError = useAppStore((s) => s.hydrateError);
  const service = useAppStore((s) => s.service);
  const stopService = useAppStore((s) => s.stopService);
  const busy = useAppStore((s) => s.busy);
  const toasts = useAppStore((s) => s.toasts);
  const dismissToast = useAppStore((s) => s.dismissToast);
  const t = useT();

  const [tab, setTab] = useState<Tab>(getInitialTab);
  const [editorId, setEditorId] = useState<string | "new" | null>(null);
  const [newProfile, setNewProfile] = useState<NewProfile>({});
  const [backupOpen, setBackupOpen] = useState(false);
  const [logsOpen, setLogsOpen] = useState(false);
  const [appFilterOpen, setAppFilterOpen] = useState(false);
  const isWide = useIsWide();
  const sheetOpen = useSheetOpen();
  useTraySync();

  useEffect(() => {
    hydrate();
  }, [hydrate]);
  const [problem, setProblem] = useState<StartupProblem | null>(null);
  useEffect(() => {
    void startupProblem().then(setProblem);
  }, []);
  useEffect(() => {
    configureKsuWebUi();
  }, []);
  useEffect(() => {
    const onHash = () => setTab(getInitialTab());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  const nav = useMemo(
    () => ({
      go(next: Tab, group: string | null = null) {
        // Sent to a group from another screen: Profiles opens on that group
        // alone, without a search left from before hiding some of it.
        if (group)
          useProfilesView.setState({
            groupFilter: group,
            section: "profiles",
            query: "",
            searchOpen: false,
          });
        setEditorId(null);
        setBackupOpen(false);
        setLogsOpen(false);
        setAppFilterOpen(false);
        setTab(next);
        window.location.hash = next;
      },
      openEditor(id: string | "new", fresh: NewProfile = {}) {
        setNewProfile(fresh);
        setEditorId(id);
      },
      openBackup() {
        setBackupOpen(true);
      },
      openLogs() {
        setLogsOpen(true);
      },
      openAppFilter() {
        setAppFilterOpen(true);
      },
    }),
    [],
  );

  const navItems: Array<{
    id: Tab;
    icon: string;
    labelKey: "nav.overview" | "nav.profiles" | "nav.subs" | "nav.settings";
  }> = [
    { id: "overview", icon: "space_dashboard", labelKey: "nav.overview" },
    { id: "profiles", icon: "dns", labelKey: "nav.profiles" },
    { id: "subs", icon: "cloud_sync", labelKey: "nav.subs" },
    { id: "settings", icon: "tune", labelKey: "nav.settings" },
  ];
  if (problem) {
    return (
      <div className={`device${isWide ? " wide" : ""}`}>
        <div className="app-main">
          <StartupProblemScreen problem={problem} />
        </div>
      </div>
    );
  }

  const nativeToast = hasKsuNativeApi();
  const navVisible = !editorId && !backupOpen && !logsOpen && !appFilterOpen;
  const loadingScreen = <LoadingScreen label={t("app.loading")} />;
  const currentScreen =
    tab === "overview" ? (
      <Overview onNavigate={nav.go} onOpenLogs={nav.openLogs} onOpenBackup={nav.openBackup} />
    ) : tab === "profiles" ? (
      <Profiles onOpenEditor={nav.openEditor} />
    ) : tab === "subs" ? (
      <Subscriptions onOpenGroup={(group) => nav.go("profiles", group)} />
    ) : (
      <Settings
        onOpenBackup={nav.openBackup}
        onOpenLogs={nav.openLogs}
        onOpenAppFilter={nav.openAppFilter}
      />
    );

  return (
    <div className={`device${isWide ? " wide" : ""}`}>
      {isWide && (
        <nav
          className={`siderail${!navVisible || sheetOpen ? " hidden" : ""}`}
          aria-hidden={!navVisible || sheetOpen}
        >
          <div className="siderail-brand">kasumi</div>
          {navItems.map((n) => (
            <button
              type="button"
              key={n.id}
              className={`siderail-item${tab === n.id ? " active" : ""}`}
              onClick={() => nav.go(n.id)}
            >
              <Icon name={n.icon} />
              <span>{t(n.labelKey)}</span>
            </button>
          ))}
        </nav>
      )}

      <div className="app-main" key={tab}>
        {!hydrated && hydrateError ? (
          <div
            className="app-region screen-enter"
            role="alert"
            style={{
              alignItems: "center",
              justifyContent: "center",
              gap: 16,
              padding: 24,
              textAlign: "center",
            }}
          >
            <Icon name="error" />
            <div style={{ fontSize: 18, fontWeight: 600 }}>{t("app.loadError.title")}</div>
            <div style={{ maxWidth: 440, color: "var(--on-surface-variant)", fontSize: 14 }}>
              {t("app.loadError.body")}
            </div>
            <div style={{ color: "var(--on-surface-faint)", fontSize: 12 }}>{hydrateError}</div>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", justifyContent: "center" }}>
              <Btn variant="tonal" icon="refresh" onClick={() => void hydrate()}>
                {t("app.loadError.retry")}
              </Btn>
              {/* The core can be running while the document is unreadable; its
                  controls come from process truth, not from loaded settings. */}
              {isServiceUp(service.state) && (
                <Btn
                  variant="tonal"
                  icon="stop_circle"
                  disabled={busy}
                  onClick={() => void stopService()}
                >
                  {t("app.loadError.stop")}
                </Btn>
              )}
            </div>
          </div>
        ) : !hydrated ? (
          loadingScreen
        ) : (
          <Suspense fallback={loadingScreen}>{currentScreen}</Suspense>
        )}
      </div>

      {!isWide && navVisible && (
        <div className="botnav">
          {navItems.map((n) => (
            <button
              type="button"
              key={n.id}
              className={`botnav-item${tab === n.id ? " active" : ""}`}
              onClick={() => nav.go(n.id)}
            >
              <div className="botnav-pill">
                <Icon name={n.icon} />
              </div>
              {t(n.labelKey)}
            </button>
          ))}
        </div>
      )}

      {editorId && (
        <Suspense fallback={null}>
          <Editor profileId={editorId} newProfile={newProfile} onClose={() => setEditorId(null)} />
        </Suspense>
      )}
      {backupOpen && (
        <Suspense fallback={null}>
          <Backup onClose={() => setBackupOpen(false)} />
        </Suspense>
      )}
      {logsOpen && (
        <Suspense fallback={null}>
          <Logs onClose={() => setLogsOpen(false)} />
        </Suspense>
      )}
      {appFilterOpen && (
        <Suspense fallback={null}>
          <AppFilterPage onBack={() => setAppFilterOpen(false)} />
        </Suspense>
      )}
      <ConfirmHost />
      {!nativeToast && <Toaster toasts={toasts} onDismiss={dismissToast} />}
    </div>
  );
}
