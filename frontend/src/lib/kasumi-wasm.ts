import { resolveCargoWasmPath } from "../../scripts/wasm-path";
import type {
  AdvancedSettings_Serialize as AdvancedSettings,
  AppState_Serialize,
  AssetDraftInput,
  AssetDraftIssue,
  BlockCatchAllReport,
  CoreResolution,
  DeviceFacts_Serialize as DeviceFacts,
  Group,
  HopConflict,
  HwidSource,
  IdentityInput_Serialize as IdentityInput,
  ImportedProxyGroup,
  ImportMode,
  MutationIntent_Serialize as MutationIntent,
  PortCollision,
  Profile,
  ProfileFieldIssue,
  Protocol,
  ProxyGroupMember,
  ReadinessReport,
  ResolvedIdentity,
  ResolvedImport_Serialize as ResolvedImport,
  Route,
  RouteAssignment,
  RoutePackage_Serialize as RoutePackage,
  RouteSharePayload,
  RoutingImport_Serialize as RoutingImport,
  RoutingRule,
  RuleBlock_Serialize as RuleBlock,
  SubOwnershipInfo,
  Subscription_Serialize as Subscription,
  SubscriptionUrlSecurity,
  WasmRequest_Deserialize,
} from "../generated/bindings";
import type { AppState } from "./bridge";

interface KasumiWasmExports extends WebAssembly.Exports {
  memory: WebAssembly.Memory;
  alloc(len: number): number;
  dealloc(ptr: number, len: number): void;
  call(ptr: number, len: number): bigint;
}

type WasmEnvelope<T> = { ok: true; value: T } | { ok: false; error: string };

/** The pure wasm restore result: no backend revision (the bridge adds it). */
type BackupRestored = { state: AppState; skippedProfiles: number };

const encoder = new TextEncoder();
const decoder = new TextDecoder();

let wasmPromise: Promise<KasumiWasmExports> | null = null;

async function readWasmBytes(): Promise<BufferSource> {
  const isNode = typeof process !== "undefined" && Boolean(process.versions?.node);
  if (isNode) {
    const [{ execFileSync }, { readFile }, { dirname, resolve }, { fileURLToPath }] =
      await Promise.all([
        import(/* @vite-ignore */ "node:child_process"),
        import(/* @vite-ignore */ "node:fs/promises"),
        import(/* @vite-ignore */ "node:path"),
        import(/* @vite-ignore */ "node:url"),
      ]);
    const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
    const wasmFile = resolveCargoWasmPath(repoRoot, process.env, { execFileSync, resolve });
    return readFile(wasmFile);
  }

  const baseUrl = import.meta.env?.BASE_URL ?? "./";
  const base =
    typeof document !== "undefined"
      ? new URL(baseUrl, document.baseURI)
      : new URL(baseUrl, globalThis.location?.href ?? "http://localhost/");
  const res = await fetch(new URL("kasumi_wasm.wasm", base));
  if (!res.ok) {
    throw new Error(`failed to load kasumi_wasm.wasm: ${res.status} ${res.statusText}`);
  }
  return res.arrayBuffer();
}

async function loadWasm(): Promise<KasumiWasmExports> {
  if (!wasmPromise) {
    wasmPromise = (async () => {
      const bytes = await readWasmBytes();
      let memory: WebAssembly.Memory | null = null;
      const { instance } = await WebAssembly.instantiate(bytes, {
        env: {
          kasumi_wasm_random(ptr: number, len: number): number {
            if (!memory || len < 0) return -1;
            const cryptoObj = globalThis.crypto;
            if (!cryptoObj?.getRandomValues) return -1;
            const view = new Uint8Array(memory.buffer, ptr >>> 0, len >>> 0);
            for (let offset = 0; offset < view.length; offset += 65536) {
              cryptoObj.getRandomValues(
                view.subarray(offset, Math.min(offset + 65536, view.length)),
              );
            }
            return 0;
          },
        },
      });
      const exports = instance.exports as KasumiWasmExports;
      memory = exports.memory;
      return exports;
    })().catch((err) => {
      wasmPromise = null;
      throw err;
    });
  }
  return wasmPromise;
}

async function callWasm<T>(req: WasmRequest_Deserialize): Promise<T> {
  const exports = await loadWasm();
  const encoded = encoder.encode(JSON.stringify(req));
  const inLen = encoded.byteLength;
  const inPtr = inLen > 0 ? exports.alloc(inLen) : 0;
  if (inLen > 0 && inPtr === 0) {
    throw new Error("kasumi-wasm allocation failed");
  }
  let packed = 0n;
  try {
    if (inLen > 0) {
      new Uint8Array(exports.memory.buffer, inPtr >>> 0, inLen).set(encoded);
    }
    packed = exports.call(inPtr >>> 0, inLen);
  } finally {
    if (inLen > 0) {
      exports.dealloc(inPtr >>> 0, inLen);
    }
  }
  const outPtr = Number(packed & 0xffff_ffffn);
  const outLen = Number((packed >> 32n) & 0xffff_ffffn);
  // `pack_response` hands back 0 only when the allocation for the response failed
  // (a real body always has a non-null pointer), so reading address 0 here would
  // parse unrelated memory instead of failing.
  if (outPtr === 0 && outLen === 0) {
    throw new Error("kasumi-wasm response allocation failed");
  }
  let raw: string;
  try {
    raw = decoder.decode(new Uint8Array(exports.memory.buffer, outPtr, outLen));
  } finally {
    if (outLen > 0) {
      exports.dealloc(outPtr, outLen);
    }
  }
  const parsed = JSON.parse(raw) as WasmEnvelope<T>;
  if (!parsed.ok) {
    throw new Error(parsed.error);
  }
  return parsed.value;
}

export function applyMutation(
  state: AppState | AppState_Serialize,
  intent: MutationIntent,
  supportsProxyModes?: boolean,
): Promise<AppState_Serialize> {
  return callWasm<AppState_Serialize>({
    op: "applyMutation",
    state,
    intent,
    supportsProxyModes: supportsProxyModes ?? null,
  });
}

export function importBackup(
  state: AppState,
  backup: AppState_Serialize,
  mode: ImportMode,
  supportsProxyModes?: boolean,
): Promise<BackupRestored> {
  return callWasm<BackupRestored>({
    op: "importBackup",
    state,
    backup,
    mode,
    supportsProxyModes: supportsProxyModes ?? null,
  });
}

export function normalizeRoutes(state: AppState): Promise<AppState> {
  return callWasm<AppState>({ op: "normalizeRoutes", state });
}

export function normalizeProfile(profile: Profile): Promise<Profile> {
  return callWasm<Profile>({ op: "normalizeProfile", profile });
}

export async function resolveRouteAssignments(
  profiles: Profile[],
  routes: Route[],
): Promise<Record<string, RouteAssignment>> {
  const raw = await callWasm<Record<string, RouteAssignment>>({
    op: "resolveRouteAssignments",
    profiles,
    routes,
  });
  const out = Object.create(null) as Record<string, RouteAssignment>;
  for (const [k, v] of Object.entries(raw)) {
    Object.defineProperty(out, k, {
      value: v,
      enumerable: true,
      configurable: true,
      writable: true,
    });
  }
  return out;
}

export function subOwnership(
  groups: Group[],
  profiles: Profile[],
  subscriptions: Subscription[],
  subId: string,
): Promise<SubOwnershipInfo> {
  return callWasm<SubOwnershipInfo>({
    op: "subOwnership",
    groups,
    profiles,
    subscriptions,
    subId,
  });
}

export function validateProfile(profile: Profile): Promise<ProfileFieldIssue[]> {
  return callWasm<ProfileFieldIssue[]>({ op: "validateProfile", profile });
}

export function switchProfileProtocol(profile: Profile, protocol: Protocol): Promise<Profile> {
  return callWasm<Profile>({ op: "switchProfileProtocol", profile, protocol });
}

export function buildRouteShare(
  route: Route,
  blocks: RuleBlock[],
  profileIds: string[],
): Promise<RouteSharePayload> {
  return callWasm<RouteSharePayload>({ op: "buildRouteShare", route, blocks, profileIds });
}

export function parseRoutePackage(text: string): Promise<RoutePackage | null> {
  return callWasm<RoutePackage | null>({ op: "parseRoutePackage", text });
}

export function routingPackage(routing: RoutingImport): Promise<RoutePackage> {
  return callWasm<RoutePackage>({ op: "routingPackage", routing });
}

export function validateAssetDraft(
  draft: AssetDraftInput,
  takenNames: string[],
): Promise<AssetDraftIssue[]> {
  return callWasm<AssetDraftIssue[]>({ op: "validateAssetDraft", draft, takenNames });
}

export function analyzeRuleBlocks(blocks: RuleBlock[]): Promise<BlockCatchAllReport[]> {
  return callWasm<BlockCatchAllReport[]>({ op: "analyzeRuleBlocks", blocks });
}

export function catchAllRules(rules: RoutingRule[]): Promise<boolean[]> {
  return callWasm<boolean[]>({ op: "catchAllRules", rules });
}

export function parseRoutingRules(text: string): Promise<RoutingRule[]> {
  return callWasm<RoutingRule[]>({ op: "parseRoutingRules", text });
}

export function validateFilterRegex(pattern: string): Promise<boolean> {
  return callWasm<boolean>({ op: "validateFilterRegex", pattern });
}

export function resolveProxyGroupMembers(
  state: AppState,
  groupId: string,
): Promise<{
  members: ProxyGroupMember[];
  excluded: { profileId: string; reason: string }[];
  unavailable: { profileId: string; reason: string }[];
  truncated: boolean;
}> {
  return callWasm({ op: "resolveProxyGroupMembers", state, groupId });
}

export function validateProxyGroups(state: AppState): Promise<string[]> {
  return callWasm<string[]>({ op: "validateProxyGroups", state });
}

/** The groups the shared routing plan materializes for the state's saved
 *  active root — reachable only, exactly as a launch would compile them. */
export function materializedProxyGroups(state: AppState): Promise<string[]> {
  return callWasm<string[]>({ op: "materializedProxyGroups", state });
}

export function checkSubscriptionUrlSecurity(url: string): Promise<SubscriptionUrlSecurity> {
  return callWasm<SubscriptionUrlSecurity>({ op: "checkSubscriptionUrlSecurity", url });
}

export function extractShareUris(text: string): Promise<string[]> {
  return callWasm<string[]>({ op: "extractShareUris", text });
}

export function parseShareLinks(text: string, groupId?: string): Promise<Profile[]> {
  return callWasm<Profile[]>({ op: "parseShareLinks", text, groupId: groupId ?? null });
}

export function buildShareLink(profile: Profile): Promise<string> {
  return callWasm<string>({ op: "buildShareLink", profile });
}

export function resolveImportInput(
  text: string,
  unavailable: Protocol[] = [],
): Promise<ResolvedImport> {
  return callWasm<ResolvedImport>({ op: "resolveImportInput", text, unavailable });
}

export function revealSubscriptionUrl(url: string): Promise<string> {
  return callWasm<string>({ op: "revealSubscriptionUrl", url });
}

export function resolveCores(
  profiles: Profile[],
  storedProfiles: Profile[],
  settings: AdvancedSettings,
): Promise<CoreResolution[]> {
  return callWasm<CoreResolution[]>({
    op: "resolveCores",
    profiles,
    storedProfiles,
    settings,
  });
}

export function chainCandidates(profile: Profile, storedProfiles: Profile[]): Promise<string[]> {
  return callWasm<string[]>({ op: "chainCandidates", profile, storedProfiles });
}

export function chainConflicts(
  profile: Profile,
  storedProfiles: Profile[],
): Promise<HopConflict[]> {
  return callWasm<HopConflict[]>({ op: "chainConflicts", profile, storedProfiles });
}

export function checkLocalPorts(
  settings: AdvancedSettings,
  supportsProxyModes = false,
): Promise<PortCollision | null> {
  return callWasm<PortCollision | null>({
    op: "checkLocalPorts",
    settings,
    supportsProxyModes,
  });
}

export function resolveRequestIdentity(params: {
  state: AppState;
  subId?: string | null;
  input?: IdentityInput | null;
  facts: DeviceFacts;
  autoHwid: string;
  autoHwidSource: HwidSource;
  metaEntries?: [string, string][];
  unixSecs?: number;
}): Promise<ResolvedIdentity> {
  return callWasm<ResolvedIdentity>({
    op: "resolveRequestIdentity",
    state: params.state,
    subId: params.subId ?? null,
    input: params.input ?? null,
    facts: params.facts,
    autoHwid: params.autoHwid,
    autoHwidSource: params.autoHwidSource,
    metaEntries: params.metaEntries ?? [],
    unixSecs: params.unixSecs ?? Math.floor(Date.now() / 1000),
  });
}

export function applySubscriptionProfiles(
  state: AppState,
  subId: string,
  freshRaw: Profile[],
  fetchedAt: string,
  providerGroups?: ImportedProxyGroup[],
): Promise<AppState> {
  return callWasm<AppState>({
    op: "applySubscriptionProfiles",
    state,
    subId,
    freshRaw,
    fetchedAt,
    providerGroups,
  });
}

/** Where each of the subscription's profile ids points in `freshRaw`. */
export function refreshedProfileIds(
  state: AppState,
  subId: string,
  freshRaw: Profile[],
): Promise<Record<string, string | null>> {
  return callWasm<Record<string, string | null>>({
    op: "refreshedProfileIds",
    state,
    subId,
    freshRaw,
  });
}

export function checkReadiness(
  state: AppState,
  profileId?: string | null,
  supportsProxyModes = false,
): Promise<ReadinessReport> {
  return callWasm<ReadinessReport>({
    op: "checkReadiness",
    state,
    profileId: profileId ?? null,
    supportsProxyModes,
  });
}
