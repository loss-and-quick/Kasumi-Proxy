// ============================================================
// src/lib/bridge-provider.ts
// Selects the bridge implementation based on the environment.
//  - Desktop Tauri window → tauriBridge (native IPC to the in-process backend)
//  - Real device / daemon-served UI → wsBridge (typed WebSocket to the daemon)
//  - Browser dev → mockBridge
// Override with VITE_BRIDGE_MODE = "tauri" | "ksu" | "mock".
// ============================================================
import type { Bridge } from "./bridge";
import { getRuntimeBridgeMode } from "./ksu-webui";

type BridgeMode = "tauri" | "ksu" | "mock";

let loadedBridge: Bridge | null = null;
let loadingBridge: Promise<Bridge> | null = null;

function pickMode(): BridgeMode {
  const mode = import.meta.env.VITE_BRIDGE_MODE;
  if (mode === "tauri" || mode === "mock" || mode === "ksu") return mode;
  // The Tauri webview injects this global; prefer native IPC when present.
  if (typeof window !== "undefined" && "__TAURI_INTERNALS__" in window) return "tauri";
  return getRuntimeBridgeMode() === "mock" ? "mock" : "ksu";
}

async function loadBridge(): Promise<Bridge> {
  if (loadedBridge) return loadedBridge;
  if (!loadingBridge) {
    const mode = pickMode();
    loadingBridge =
      mode === "tauri"
        ? import("./tauri-bridge").then((module) => module.tauriBridge)
        : mode === "ksu"
          ? import("./ws-bridge").then((module) => module.wsBridge)
          : import("./mock-bridge").then((module) => module.mockBridge);
    loadingBridge = loadingBridge.then((bridge) => {
      loadedBridge = bridge;
      return bridge;
    });
  }
  return loadingBridge;
}

export const bridge: Bridge = {
  async start(profileId) {
    return (await loadBridge()).start(profileId);
  },
  async stop() {
    return (await loadBridge()).stop();
  },
  async restart() {
    return (await loadBridge()).restart();
  },
  async status() {
    return (await loadBridge()).status();
  },
  onStatus(cb) {
    let unsubscribed = false;
    let dispose: (() => void) | null = null;

    void loadBridge().then((impl) => {
      if (unsubscribed) return;
      dispose = impl.onStatus(cb);
    });

    return () => {
      unsubscribed = true;
      dispose?.();
    };
  },
  async capabilities() {
    return (await loadBridge()).capabilities();
  },
  async ping(profileId) {
    return (await loadBridge()).ping(profileId);
  },
  async pingAll(ids, onResult, scope, onAdmitted) {
    return (await loadBridge()).pingAll(ids, onResult, scope, onAdmitted);
  },
  async diagnosticScope(groupId, expectedRevision) {
    return (await loadBridge()).diagnosticScope(groupId, expectedRevision);
  },
  async realPing(profileId) {
    return (await loadBridge()).realPing(profileId);
  },
  async probeConnection() {
    return (await loadBridge()).probeConnection();
  },
  async realPingAll(ids, onResult, scope, onAdmitted) {
    return (await loadBridge()).realPingAll(ids, onResult, scope, onAdmitted);
  },
  async speedTest(profileId) {
    return (await loadBridge()).speedTest(profileId);
  },
  async speedTestAll(ids, onResult, scope, onAdmitted) {
    return (await loadBridge()).speedTestAll(ids, onResult, scope, onAdmitted);
  },
  async log(input) {
    return (await loadBridge()).log(input);
  },
  async testLog(profileId, kind) {
    return (await loadBridge()).testLog(profileId, kind);
  },
  async clearLogs() {
    return (await loadBridge()).clearLogs();
  },
  async readState() {
    return (await loadBridge()).readState();
  },
  async mutate(intent) {
    return (await loadBridge()).mutate(intent);
  },
  async mutateAtRevision(expectedRevision, intent) {
    return (await loadBridge()).mutateAtRevision(expectedRevision, intent);
  },
  async fetchSubscription(url, opts) {
    return (await loadBridge()).fetchSubscription(url, opts);
  },
  async applySubscription(subId) {
    return (await loadBridge()).applySubscription(subId);
  },
  async openUrl(url) {
    return (await loadBridge()).openUrl(url);
  },
  async resolveRequestIdentity(req) {
    return (await loadBridge()).resolveRequestIdentity(req);
  },
  onSubApplied(cb) {
    let unsubscribed = false;
    let dispose: (() => void) | null = null;

    void loadBridge().then((impl) => {
      if (unsubscribed) return;
      dispose = impl.onSubApplied(cb);
    });

    return () => {
      unsubscribed = true;
      dispose?.();
    };
  },
  onAssetsUpdated(cb) {
    let unsubscribed = false;
    let dispose: (() => void) | null = null;

    void loadBridge().then((impl) => {
      if (unsubscribed) return;
      dispose = impl.onAssetsUpdated(cb);
    });

    return () => {
      unsubscribed = true;
      dispose?.();
    };
  },
  async downloadAsset(filename, url, mode) {
    return (await loadBridge()).downloadAsset(filename, url, mode);
  },
  async listAssets() {
    return (await loadBridge()).listAssets();
  },
  async listApps() {
    return (await loadBridge()).listApps();
  },
  async reloadAppFilter() {
    return (await loadBridge()).reloadAppFilter();
  },
  async resolveCores(profiles) {
    return (await loadBridge()).resolveCores(profiles);
  },
  async chainCandidates(profile) {
    return (await loadBridge()).chainCandidates(profile);
  },
  async chainConflicts(profile) {
    return (await loadBridge()).chainConflicts(profile);
  },
  async checkReadiness(profileId) {
    return (await loadBridge()).checkReadiness(profileId);
  },
  async checkLocalPorts(settings) {
    return (await loadBridge()).checkLocalPorts(settings);
  },
  async catchAllRules(rules) {
    return (await loadBridge()).catchAllRules(rules);
  },
  async resolveRoutes() {
    return (await loadBridge()).resolveRoutes();
  },
  async subOwnership(subId) {
    return (await loadBridge()).subOwnership(subId);
  },
  async resolveProxyGroupMembers(state, groupId) {
    return (await loadBridge()).resolveProxyGroupMembers(state, groupId);
  },
  async validateProxyGroups(state) {
    return (await loadBridge()).validateProxyGroups(state);
  },
  async validateProfile(profile) {
    return (await loadBridge()).validateProfile(profile);
  },
  async switchProfileProtocol(profile, protocol) {
    return (await loadBridge()).switchProfileProtocol(profile, protocol);
  },
  async buildRouteShare(route, blocks, profileIds) {
    return (await loadBridge()).buildRouteShare(route, blocks, profileIds);
  },
  async parseRoutePackage(text) {
    return (await loadBridge()).parseRoutePackage(text);
  },
  async validateAssetDraft(draft, takenNames) {
    return (await loadBridge()).validateAssetDraft(draft, takenNames);
  },
  async analyzeRuleBlocks(blocks) {
    return (await loadBridge()).analyzeRuleBlocks(blocks);
  },
  async parseRoutingRules(text) {
    return (await loadBridge()).parseRoutingRules(text);
  },
  async probeTlsCert(req) {
    return (await loadBridge()).probeTlsCert(req);
  },
  async validateFilterRegex(pattern) {
    return (await loadBridge()).validateFilterRegex(pattern);
  },
  async checkSubscriptionUrlSecurity(url) {
    return (await loadBridge()).checkSubscriptionUrlSecurity(url);
  },
  async parseShareLinks(text) {
    return (await loadBridge()).parseShareLinks(text);
  },
  async resolveImportInput(text) {
    return (await loadBridge()).resolveImportInput(text);
  },
  async revealSubscriptionUrl(url) {
    return (await loadBridge()).revealSubscriptionUrl(url);
  },
  async buildShareLink(profile) {
    return (await loadBridge()).buildShareLink(profile);
  },
  async exportBackup() {
    return (await loadBridge()).exportBackup();
  },
  async importBackup(backup, mode) {
    return (await loadBridge()).importBackup(backup, mode);
  },
  async importBackupAtRevision(expectedRevision, backup, mode) {
    return (await loadBridge()).importBackupAtRevision(expectedRevision, backup, mode);
  },
};
