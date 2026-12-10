import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import type {
  AppState_Serialize,
  Group,
  Profile,
  Route,
  Route_Serialize,
  RouteAssignment,
  RoutingRule,
  RuleBlock_Serialize,
  SubOwnershipInfo,
} from "../../generated/bindings";
import { DEFAULT_ROUTE_ID, NEW_SUB_DEFAULTS, SCHEMA_VERSION } from "../../generated/defaults";
import { mergeSettings } from "../../store/defaults";
import type { MutationIntent, Subscription } from "../bridge";
import {
  applyMutation,
  normalizeProfile,
  resolveRouteAssignments,
  subOwnership,
} from "../kasumi-wasm";

interface ParityCase {
  name: string;
  state: Record<string, unknown>;
  intent: MutationIntent;
  supportsProxyModes?: boolean;
  expected?: Record<string, unknown>;
  expectedError?: string;
  expectedSubOwnership?: {
    subId: string;
    expected: SubOwnershipInfo;
  };
  expectedRouteAssignments?: Record<string, RouteAssignment>;
}

interface ParityCorpus {
  cases: ParityCase[];
}

const CORPUS_PATH = resolve(
  __dirname,
  "../../../../crates/kasumi-core/tests/fixtures/mutation_parity.json",
);
const corpus = JSON.parse(readFileSync(CORPUS_PATH, "utf8")) as ParityCorpus;

function defaultAppState(): AppState_Serialize {
  return {
    profiles: [],
    groups: [{ id: "g-main", name: "Main" }],
    subscriptions: [],
    ruleBlocks: [],
    routes: [
      {
        id: DEFAULT_ROUTE_ID,
        name: "Default",
        enabled: true,
        profiles: [],
        groups: [],
        blocks: [],
        finalOutbound: "proxy",
        sourceSubId: null,
      },
    ],
    assetFiles: [],
    settings: mergeSettings({}),
    activeId: null,
    schemaVersion: SCHEMA_VERSION,
  };
}

function buildState(patch: Record<string, unknown>): AppState_Serialize {
  const base = defaultAppState();
  const settingsPatch =
    patch.settings && typeof patch.settings === "object"
      ? (patch.settings as Partial<AppState_Serialize["settings"]>)
      : {};
  return {
    ...base,
    ...(patch as Partial<AppState_Serialize>),
    settings: mergeSettings(settingsPatch),
    schemaVersion: (patch.schemaVersion as number | undefined) ?? SCHEMA_VERSION,
  };
}

function normalizeGroup(g: Group): Group {
  return g.subId != null ? { id: g.id, name: g.name, subId: g.subId } : { id: g.id, name: g.name };
}

function normalizeSub(s: Subscription): Subscription {
  const req = s.request ?? {};
  return {
    ...s,
    groupId: s.groupId ?? null,
    autoUpdate: s.autoUpdate ?? NEW_SUB_DEFAULTS.autoUpdate,
    interval: s.interval ?? NEW_SUB_DEFAULTS.interval,
    updateMode: s.updateMode ?? "auto",
    lastError: s.lastError ?? null,
    prevProfile: s.prevProfile ?? null,
    nextProfile: s.nextProfile ?? null,
    provider: s.provider ?? null,
    manualTitle: s.manualTitle ?? false,
    providerIntervalHours: s.providerIntervalHours ?? null,
    intervalOverride: s.intervalOverride ?? false,
    requestTimeoutSecs: s.requestTimeoutSecs ?? null,
    bodyEncrypted: s.bodyEncrypted ?? false,
    warnings: s.warnings ?? [],
    lastErrorKind: s.lastErrorKind ?? null,
    request: {
      sendHwid: req.sendHwid ?? null,
      hwidInCookie: req.hwidInCookie ?? null,
      hwid: req.hwid ?? null,
      deviceOs: req.deviceOs ?? null,
      osVersion: req.osVersion ?? null,
      deviceModel: req.deviceModel ?? null,
      locale: req.locale ?? null,
    },
    client: s.client ?? "happ",
    pendingChanges: s.pendingChanges ?? [],
    decisions: s.decisions ?? [],
    audit: s.audit ?? [],
    fallbackUrl: s.fallbackUrl ?? null,
    insecureByProvider: s.insecureByProvider ?? false,
    allowProviderConfigs: s.allowProviderConfigs ?? false,
  };
}

function normalizeRule(r: RoutingRule): RoutingRule {
  return {
    id: r.id,
    remarks: r.remarks ?? "",
    enabled: r.enabled ?? true,
    outboundTag: r.outboundTag,
    target: r.target ?? null,
    domain: r.domain ?? null,
    ip: r.ip ?? null,
    port: r.port ?? null,
    network: r.network ?? null,
    protocol: r.protocol ?? null,
    process: r.process ?? null,
    packageName: r.packageName ?? null,
    sourceIp: r.sourceIp ?? null,
  };
}

function normalizeBlock(b: RuleBlock_Serialize): RuleBlock_Serialize {
  return {
    id: b.id,
    name: b.name,
    rules: b.rules.map(normalizeRule),
    ...(b.sourceSubId != null ? { sourceSubId: b.sourceSubId } : {}),
  };
}

function normalizeRoute(r: Route): Route_Serialize {
  return {
    id: r.id,
    name: r.name,
    enabled: r.enabled ?? true,
    profiles: r.profiles ?? [],
    groups: r.groups ?? [],
    blocks: (r.blocks ?? []).map((b) => ({ blockId: b.blockId, enabled: b.enabled ?? true })),
    finalOutbound: r.finalOutbound || "proxy",
    finalTarget: r.finalTarget ?? null,
    sourceSubId: r.sourceSubId ?? null,
  };
}

function normalizeProxyGroups(
  groups: AppState_Serialize["proxyGroups"],
): AppState_Serialize["proxyGroups"] {
  return (groups ?? []).map((g) => ({
    ...g,
    selectedMemberKey: g.selectedMemberKey ?? null,
    members: g.members.map((m) => ({
      key: m.key,
      profileId: m.profileId ?? null,
      identity: m.identity,
      ...(m.sourceTag != null ? { sourceTag: m.sourceTag } : {}),
    })),
  }));
}

async function canonicalState(state: AppState_Serialize): Promise<AppState_Serialize> {
  return {
    profiles: await Promise.all(state.profiles.map((p: Profile) => normalizeProfile(p))),
    groups: state.groups.map(normalizeGroup),
    subscriptions: state.subscriptions.map(normalizeSub),
    ruleBlocks: state.ruleBlocks.map(normalizeBlock),
    routes: state.routes.map(normalizeRoute),
    assetFiles: state.assetFiles.map((a) => ({
      id: a.id,
      remarks: a.remarks,
      url: a.url,
      lastUpdated: a.lastUpdated ?? null,
      locked: a.locked ?? false,
    })),
    settings: mergeSettings(state.settings),
    activeId: state.activeId ?? null,
    activeTarget: state.activeTarget ?? null,
    proxyGroups: normalizeProxyGroups(state.proxyGroups),
    version: state.version ?? null,
    schemaVersion: state.schemaVersion,
  };
}

describe("mutation parity corpus", () => {
  it.each(corpus.cases)("$name", async (c) => {
    const initial = buildState(c.state);
    if (c.expectedSubOwnership) {
      const actualOwnership = await subOwnership(
        initial.groups,
        initial.profiles,
        initial.subscriptions,
        c.expectedSubOwnership.subId,
      );
      expect({
        emptyOwnedGroup: actualOwnership.emptyOwnedGroup
          ? normalizeGroup(actualOwnership.emptyOwnedGroup)
          : null,
        providerConfigCount: actualOwnership.providerConfigCount,
      }).toEqual(c.expectedSubOwnership.expected);
    }

    if (c.expectedError) {
      await expect(applyMutation(initial, c.intent, c.supportsProxyModes ?? false)).rejects.toThrow(
        c.expectedError,
      );
      return;
    }

    const actual = await applyMutation(initial, c.intent, c.supportsProxyModes ?? false);
    const expected = buildState(c.expected ?? {});
    expect(await canonicalState(actual)).toEqual(await canonicalState(expected));

    if (c.expectedRouteAssignments) {
      expect(await resolveRouteAssignments(actual.profiles, actual.routes)).toEqual(
        c.expectedRouteAssignments,
      );
    }
  });
});
