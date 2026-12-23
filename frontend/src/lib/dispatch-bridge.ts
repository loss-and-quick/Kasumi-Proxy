// ============================================================
// src/lib/dispatch-bridge.ts
// The transport-neutral Bridge implementation. Both transports (desktop Tauri
// `invoke` and the Android daemon WS) carry the same typed Command/Response
// generated from Rust (src/generated/bindings.ts); this builds the typed commands
// and parses the typed replies. Diagnostics concurrency and port allocation live in
// the daemon now — a batch here is just one per-profile call fired per id. A
// transport only provides `dispatch(cmd)` plus the two push subscriptions.
// ============================================================

import type {
  Command_Deserialize,
  DiagnosticScopeInput,
  Profile,
  Response_Serialize,
} from "../generated/bindings";
import { errorCode } from "../store/errors";
import type {
  AppEntry,
  Bridge,
  ConnectionProbe,
  ResourceUpdateMode,
  StateSnapshot,
} from "./bridge";
import { parseCapabilities, parseServiceStatus } from "./bridge";
import { profileAddress, profilePort } from "./profile-utils";
import { assertStableRevision } from "./revision-guard";

// The transport speaks the two concrete serde phases, not the `Serialize |
// Deserialize` union aliases: a command is what the backend *deserializes*
// (`Command_Deserialize`), a reply is what it *serializes* (`Response_Serialize`).
// Pinning both ends to the phase the wire actually carries lets the typed command
// literals and reply unwrapping check structurally, with no `as unknown` bridging.
/** Run one typed command and resolve its typed reply (or reject on a backend error). */
export type Dispatch = (cmd: Command_Deserialize) => Promise<Response_Serialize>;

/** Push streams a transport exposes. Each callback gets the raw payload object. */
export interface PushStreams {
  subscribeStatus(cb: (raw: unknown) => void): () => void;
  subscribeSubApplied(cb: (raw: unknown) => void): () => void;
  subscribeAssetsUpdated(cb: (raw: unknown) => void): () => void;
}

// ---- typed Response unwrapping ----

function wrongKind(r: Response_Serialize, want: string): never {
  throw new Error(`expected ${want} reply, got "${r.kind}"`);
}
// `state` carries a `StateReply`: the committed `AppState_Serialize` beside
// its StateStore revision. The UI's `AppState` is the state minus the
// backend-owned `schemaVersion`, so the reply is assignable as-is.
const asState = (r: Response_Serialize): StateSnapshot =>
  r.kind === "state" ? r.value : wrongKind(r, "state");
const asProfiles = (r: Response_Serialize): Profile[] =>
  r.kind === "profiles" ? r.value : wrongKind(r, "profiles");
const asText = (r: Response_Serialize): string =>
  r.kind === "text" ? r.value : r.kind === "ok" ? "" : wrongKind(r, "text");
const asAssets = (r: Response_Serialize): string[] =>
  r.kind === "assets" ? r.value : wrongKind(r, "assets");
// The wire carries `null` for "no result"; the Bridge contract still uses the
// `-1` sentinel (collapsed at the frontend boundary until the store migrates).
const asPing = (r: Response_Serialize): number =>
  r.kind === "ping" ? (r.value ?? -1) : wrongKind(r, "ping");
const asSpeed = (r: Response_Serialize): number =>
  r.kind === "speed" ? (r.value ?? -1) : wrongKind(r, "speed");
const asProbe = (r: Response_Serialize): ConnectionProbe =>
  r.kind === "probe" ? r.value : wrongKind(r, "probe");
const asDiagnosticScope = (r: Response_Serialize) =>
  r.kind === "diagnosticScope" ? r.value : wrongKind(r, "diagnosticScope");

/** Build a Bridge over a dispatcher + push streams. The on-disk split (state file
 *  without profiles, profiles file) and the UI's status shaping live here. */
export function createBridge(dispatch: Dispatch, push: PushStreams): Bridge {
  // Fail a batch before it filters itself to nothing when its named snapshot is
  // stale. This is an entry check only: every probe still validates against the
  // exact snapshot it loads, which stays the authoritative check.
  const requireCurrentScope = async (scope: DiagnosticScopeInput | undefined) => {
    if (!scope) return;
    asDiagnosticScope(
      await dispatch({
        cmd: "diagnosticScope",
        groupId: scope.groupId,
        expectedRevision: scope.expectedRevision,
      }),
    );
  };
  // The status command answers with the same full frame the push stream carries, so
  // `status()` reads one reply and never a push cache: a frame not yet delivered says
  // nothing about which profile the core dials now.

  const bridge: Bridge = {
    async start(profileId) {
      await dispatch({ cmd: "start", profileId: profileId ?? null });
      return this.status();
    },
    async stop() {
      await dispatch({ cmd: "stop" });
      return this.status();
    },
    async restart() {
      await dispatch({ cmd: "restart" });
      return this.status();
    },
    async status() {
      const r = await dispatch({ cmd: "status" });
      if (r.kind !== "status") wrongKind(r, "status");
      return parseServiceStatus(r.value);
    },
    onStatus(cb) {
      return push.subscribeStatus((raw) => cb(parseServiceStatus(raw)));
    },
    async capabilities() {
      const r = await dispatch({ cmd: "capabilities" });
      if (r.kind !== "capabilities") wrongKind(r, "capabilities");
      return parseCapabilities(r.value);
    },

    async ping(profileId) {
      // Read fresh: a stale cache here would wrongly report "0" for a profile it no
      // longer knows about (and pingAll fans out through this path).
      const state = (await this.readState()).state;
      const p = state.profiles.find((x) => x.meta.id === profileId);
      // -3 is a local skip (no dialable endpoint, Custom without host/port), not
      // unreachability: cleanup must never treat it as an unreachable profile.
      if (!p || !profileAddress(p) || profilePort(p) == null) return -3;
      return asPing(await dispatch({ cmd: "ping", profileId }));
    },
    async diagnosticScope(groupId, expectedRevision) {
      return asDiagnosticScope(
        await dispatch({ cmd: "diagnosticScope", groupId, expectedRevision }),
      );
    },
    async pingAll(ids, onResult, scope, onAdmitted) {
      await requireCurrentScope(scope);
      // TCP-ping needs each profile's address/port, so read fresh state rather than
      // trusting a possibly-stale cache — a stale cache would filter out the
      // requested ids and make the batch finish instantly without testing anything.
      const snapshot = await this.readState();
      // The scope command and this read are two moments: a mutation between them
      // must conflict even when the batch would filter down to nothing.
      if (scope) assertStableRevision(scope.expectedRevision, snapshot.revision, snapshot.revision);
      const state = snapshot.state;
      const out: Record<string, number> = {};
      const want = new Set(ids);
      const profiles = state.profiles.filter(
        (p) => want.has(p.meta.id) && profileAddress(p) && profilePort(p) != null,
      );
      const concurrency = state.settings.pingConcurrency ?? 10;
      // Admission is past the entry and revision checks: the UI may close its
      // sheet now, while the probes keep streaming.
      onAdmitted?.();
      let i = 0;
      // A stale scope ends the run: no further target is scheduled, but every
      // worker already running settles before the batch rejects.
      let stopped = false;
      const worker = async () => {
        while (!stopped && i < profiles.length) {
          const p = profiles[i++];
          let ms = 0;
          try {
            // We already read fresh state above and filtered to profiles with a
            // valid address/port, so dispatch the ping command directly instead of
            // going through this.ping() (which would re-read state per profile).
            ms = asPing(await dispatch({ cmd: "ping", profileId: p.meta.id, scope }));
          } catch (e) {
            // A stale scope is the run's failure, not this target's latency:
            // let the caller surface the typed conflict.
            if (errorCode(e) === "revisionConflict") {
              stopped = true;
              throw e;
            }
            // A transport failure is a failed probe, not a 0 ms result: keep it
            // negative so the store's accounting counts it as failed.
            ms = -2;
          }
          out[p.meta.id] = ms;
          onResult?.(p.meta.id, ms);
        }
      };
      const settled = await Promise.allSettled(Array.from({ length: concurrency }, worker));
      const failure = settled.find((r) => r.status === "rejected");
      if (failure) throw failure.reason;
      return out;
    },

    async realPing(profileId: string) {
      return asPing(await dispatch({ cmd: "realPing", profileId }));
    },
    async probeConnection() {
      return asProbe(await dispatch({ cmd: "probeConnection" }));
    },
    async realPingAll(ids, onResult, scope, onAdmitted) {
      await requireCurrentScope(scope);
      onAdmitted?.();
      const out: Record<string, number> = {};
      // Fire one per profile id straight at the daemon (it loads the profile from
      // disk and bounds how many probe cores run at once); each resolves
      // independently so results stream in as they land. We deliberately don't
      // gate on the cached state here — a stale cache would silently drop ids and
      // make the whole batch a no-op. Ok(None) (unreachable) comes back as -1; a
      // thrown error is the infra-failure case (-2 → "err"), kept distinct.
      let stopped = false;
      const settled = await Promise.allSettled(
        [...new Set(ids)].map(async (id) => {
          if (stopped) return;
          let ms: number;
          try {
            ms = asPing(await dispatch({ cmd: "realPing", profileId: id, scope }));
          } catch (e) {
            if (errorCode(e) === "revisionConflict") {
              stopped = true;
              throw e;
            }
            ms = -2;
          }
          out[id] = ms;
          onResult?.(id, ms);
        }),
      );
      const failure = settled.find((r) => r.status === "rejected");
      if (failure) throw failure.reason;
      return out;
    },

    async speedTest(profileId: string) {
      return asSpeed(await dispatch({ cmd: "speedTest", profileId }));
    },
    async speedTestAll(ids, onResult, scope, onAdmitted) {
      await requireCurrentScope(scope);
      onAdmitted?.();
      const out: Record<string, number> = {};
      // Same as realPingAll: drive the batch off the ids the caller passed, not the
      // cached state — the daemon resolves each profile by id, so a stale cache
      // must never be allowed to collapse the list into a silent no-op.
      let stopped = false;
      const settled = await Promise.allSettled(
        [...new Set(ids)].map(async (id) => {
          if (stopped) return;
          let bps: number;
          try {
            bps = asSpeed(await dispatch({ cmd: "speedTest", profileId: id, scope }));
          } catch (e) {
            if (errorCode(e) === "revisionConflict") {
              stopped = true;
              throw e;
            }
            bps = -2;
          }
          out[id] = bps;
          onResult?.(id, bps);
        }),
      );
      const failure = settled.find((r) => r.status === "rejected");
      if (failure) throw failure.reason;
      return out;
    },

    async log(input) {
      return asText(
        await dispatch({
          cmd: "log",
          target: input?.target ?? "daemon",
          lines: input?.lines ?? 300,
        }),
      );
    },
    async testLog(profileId, kind) {
      return asText(await dispatch({ cmd: "testLog", profileId, kind }));
    },
    async clearLogs() {
      return okResult(() => dispatch({ cmd: "clearLogs" }));
    },

    async readState() {
      // One read: the backend returns the full canonical state — profiles merged in,
      // schema-migrated and normalized (base group ensured, legacy assets dropped,
      // dangling active_id nulled). The UI renders it as-is; no client-side merge,
      // ensure, or persist (the read counterpart of the single Mutate write path).
      return asState(await dispatch({ cmd: "readState" }));
    },
    async mutate(intent) {
      return asState(await dispatch({ cmd: "mutate", intent }));
    },
    async mutateAtRevision(expectedRevision, intent) {
      return asState(await dispatch({ cmd: "mutateAtRevision", expectedRevision, intent }));
    },

    async fetchSubscription(url, opts) {
      const profiles = await dispatch({
        cmd: "fetchSubscription",
        url,
        mode: opts?.mode ?? "auto",
        userAgent: opts?.userAgent ?? null,
        allowInsecure: opts?.allowInsecure ?? false,
      });
      return asProfiles(profiles);
    },
    async applySubscription(subId) {
      // Returns the canonical state — refresh the cache like readState/mutate do, so
      // the next cache reader (e.g. ping's address/port lookup) can't drift after a
      // subscription apply swaps the profile set out from under it.
      return asState(await dispatch({ cmd: "applySubscription", subId }));
    },
    async openUrl(url) {
      await dispatch({ cmd: "openUrl", url });
    },
    async resolveRequestIdentity({ subId, input }) {
      const r = await dispatch({
        cmd: "resolveRequestIdentity",
        subId: subId ?? null,
        input: input ?? null,
      });
      return r.kind === "requestIdentity" ? r.value : wrongKind(r, "requestIdentity");
    },
    onSubApplied(cb) {
      return push.subscribeSubApplied((raw) => {
        const o = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
        if (typeof o.subId === "string") {
          cb({
            subId: o.subId,
            remarks: typeof o.remarks === "string" ? o.remarks : "",
            count: typeof o.count === "number" ? o.count : 0,
          });
        }
      });
    },
    onAssetsUpdated(cb) {
      return push.subscribeAssetsUpdated((raw) => {
        const o = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
        if (Array.isArray(o.remarks)) {
          cb({
            remarks: o.remarks.filter((r): r is string => typeof r === "string"),
            restartPending: o.restartPending === true,
          });
        }
      });
    },
    async downloadAsset(filename, url, mode: ResourceUpdateMode = "auto") {
      return okResult(() => dispatch({ cmd: "downloadAsset", filename, url, mode }));
    },
    async listAssets() {
      return asAssets(await dispatch({ cmd: "listAssets" }));
    },
    async listApps(): Promise<AppEntry[]> {
      const r = await dispatch({ cmd: "listApps" });
      if (r.kind !== "apps") return [];
      return r.value
        .filter((x) => !!x && typeof x.pkg === "string" && typeof x.uid === "number")
        .map((x) => ({
          pkg: x.pkg,
          uid: x.uid,
          system: x.system,
          label: x.label ?? undefined,
          iconUrl: x.icon ?? undefined,
          exe: x.exe ?? undefined,
        }));
    },
    async reloadAppFilter() {
      return okResult(() => dispatch({ cmd: "reloadAppFilter" }));
    },

    async resolveCores(profiles) {
      const r = await dispatch({ cmd: "resolveCores", profiles });
      return r.kind === "coreResolutions" ? r.value : wrongKind(r, "coreResolutions");
    },

    async chainCandidates(profile) {
      const r = await dispatch({ cmd: "chainCandidates", profile });
      return r.kind === "profileIds" ? r.value : wrongKind(r, "profileIds");
    },

    async chainConflicts(profile) {
      const r = await dispatch({ cmd: "chainConflicts", profile });
      return r.kind === "hopConflicts" ? r.value : wrongKind(r, "hopConflicts");
    },

    async checkReadiness(profileId) {
      const r = await dispatch({ cmd: "checkReadiness", profileId: profileId ?? null });
      return r.kind === "readiness" ? r.value : wrongKind(r, "readiness");
    },

    async checkLocalPorts(settings) {
      const r = await dispatch({ cmd: "checkLocalPorts", settings });
      return r.kind === "portCollision" ? r.value : wrongKind(r, "portCollision");
    },

    async catchAllRules(rules) {
      const r = await dispatch({ cmd: "catchAllRules", rules });
      return r.kind === "flags" ? r.value : wrongKind(r, "flags");
    },

    async resolveRoutes() {
      const r = await dispatch({ cmd: "resolveRoutes" });
      return r.kind === "routeAssignments" ? r.value : wrongKind(r, "routeAssignments");
    },

    async subOwnership(subId) {
      const r = await dispatch({ cmd: "subOwnership", subId });
      return r.kind === "subOwnership" ? r.value : wrongKind(r, "subOwnership");
    },
    // Membership resolution runs in the backend (the same pure domain code
    // the WASM/mock path uses) against the state the caller supplies, which
    // may carry an unsaved draft group.
    async resolveProxyGroupMembers(state, groupId) {
      const r = await dispatch({ cmd: "resolveProxyGroupMembers", state, groupId });
      return r.kind === "proxyGroupMembers" ? r.value : wrongKind(r, "proxyGroupMembers");
    },
    async validateProxyGroups(state) {
      const r = await dispatch({ cmd: "validateProxyGroups", state });
      return r.kind === "proxyGroupErrors" ? r.value : wrongKind(r, "proxyGroupErrors");
    },

    async validateProfile(profile) {
      const r = await dispatch({ cmd: "validateProfile", profile });
      return r.kind === "profileIssues" ? r.value : wrongKind(r, "profileIssues");
    },

    async switchProfileProtocol(profile, protocol) {
      const r = await dispatch({ cmd: "switchProfileProtocol", profile, protocol });
      return r.kind === "profile" ? r.value : wrongKind(r, "profile");
    },

    async buildRouteShare(route, blocks, profileIds) {
      const r = await dispatch({ cmd: "buildRouteShare", route, blocks, profileIds });
      return r.kind === "routeShare" ? r.value : wrongKind(r, "routeShare");
    },

    async parseRoutePackage(text) {
      const r = await dispatch({ cmd: "parseRoutePackage", text });
      return r.kind === "routePackage" ? r.value : wrongKind(r, "routePackage");
    },

    async validateAssetDraft(draft, takenNames) {
      const r = await dispatch({ cmd: "validateAssetDraft", draft, takenNames });
      return r.kind === "assetDraftIssues" ? r.value : wrongKind(r, "assetDraftIssues");
    },

    async analyzeRuleBlocks(blocks) {
      const r = await dispatch({ cmd: "analyzeRuleBlocks", blocks });
      return r.kind === "blockCatchAllReports" ? r.value : wrongKind(r, "blockCatchAllReports");
    },

    async parseRoutingRules(text) {
      const r = await dispatch({ cmd: "parseRoutingRules", text });
      return r.kind === "routingRules" ? r.value : wrongKind(r, "routingRules");
    },

    async probeTlsCert(req) {
      const r = await dispatch({
        cmd: "probeTlsCert",
        host: req.host,
        port: req.port,
        sni: req.sni ?? null,
        alpn: req.alpn ?? [],
        insecure: req.insecure ?? true,
        disableSni: req.disableSni ?? false,
      });
      return r.kind === "tlsCert" ? r.value : wrongKind(r, "tlsCert");
    },

    async validateFilterRegex(pattern) {
      const r = await dispatch({ cmd: "validateFilterRegex", pattern });
      return r.kind === "filterRegexValid" ? r.value : wrongKind(r, "filterRegexValid");
    },

    async checkSubscriptionUrlSecurity(url) {
      const r = await dispatch({ cmd: "checkSubscriptionUrlSecurity", url });
      return r.kind === "subscriptionUrlSecurity"
        ? r.value
        : wrongKind(r, "subscriptionUrlSecurity");
    },

    async parseShareLinks(text) {
      const r = await dispatch({ cmd: "parseShareLinks", text });
      return asProfiles(r);
    },
    async resolveImportInput(text) {
      const r = await dispatch({ cmd: "resolveImportInput", text });
      return r.kind === "importInput" ? r.value : wrongKind(r, "importInput");
    },
    async revealSubscriptionUrl(url) {
      return asText(await dispatch({ cmd: "revealSubscriptionUrl", url }));
    },
    async buildShareLink(p) {
      return asText(await dispatch({ cmd: "buildShareLink", profile: p }));
    },
    async exportBackup() {
      const { state } = await this.readState();
      return new Blob([JSON.stringify(state, null, 2)], { type: "application/json" });
    },
    async importBackup(backup, mode) {
      const r = await dispatch({ cmd: "importBackup", backup, mode });
      if (r.kind !== "backupRestored") wrongKind(r, "backupRestored");
      return r.value;
    },
    async importBackupAtRevision(expectedRevision, backup, mode) {
      const r = await dispatch({ cmd: "importBackupAtRevision", expectedRevision, backup, mode });
      if (r.kind !== "backupRestored") wrongKind(r, "backupRestored");
      return r.value;
    },
  };
  return bridge;
}

/** A typed dispatch rejects on a backend error, so reaching the resolve = success. */
async function okResult(run: () => Promise<unknown>): Promise<{ ok: boolean; error?: string }> {
  try {
    await run();
    return { ok: true };
  } catch (e) {
    return { ok: false, error: e instanceof Error ? e.message : String(e) };
  }
}
