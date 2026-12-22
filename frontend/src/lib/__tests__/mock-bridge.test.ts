import { resolve } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { wasmPath } from "../../../scripts/build-wasm";
import { resolveCargoWasmPath } from "../../../scripts/wasm-path";
import type {
  AppState_Serialize,
  Profile,
  ProxyGroup_Serialize,
  ProxyGroupMember_Serialize,
} from "../../generated/bindings";
import { SCHEMA_VERSION } from "../../generated/defaults";
import { AppStateSchema } from "../../generated/schemas";
import {
  applyMutation,
  applySubscriptionProfiles,
  normalizeRoutes,
  resolveRouteAssignments,
} from "../kasumi-wasm";
import { diagnosticScopePlan, mockBridge } from "../mock-bridge";

const mutateState = async (intent: Parameters<typeof mockBridge.mutate>[0]) =>
  (await mockBridge.mutate(intent)).state;

import { emptyProfile, type ProfileOf, profileAddress, profilePort } from "../profile-utils";

const flat = { protocol: "trojan", id: "t1", remarks: "Home", address: "ex.com", port: 443 };

/** The mock's state as a backup, with `profiles` in their place. */
async function backupWith(profiles: unknown[]): Promise<AppState_Serialize> {
  return {
    ...(await mockBridge.readState()).state,
    profiles: profiles as Profile[],
    schemaVersion: 0,
  };
}

describe("mockBridge", () => {
  it("advances the snapshot revision on every write", async () => {
    const first = await mockBridge.readState();
    await mockBridge.mutate({ kind: "ensureGroup", id: "g-rev", name: "Rev", subId: null });
    const second = await mockBridge.readState();
    expect(second.revision).toBe(first.revision + 1);
    const restored = await mockBridge.importBackup(await backupWith([]), "merge");
    expect(restored.revision).toBe(second.revision + 1);
  });

  it("reads back a backup exported from it", async () => {
    const text = await (await mockBridge.exportBackup()).text();
    const parsed = AppStateSchema.safeParse(JSON.parse(text));
    expect(parsed.success).toBe(true);
    const backup = await backupWith((await mockBridge.readState()).state.profiles);
    const restored = await mockBridge.importBackup(backup, "merge");
    expect(restored.skippedProfiles).toBe(0);
  });

  it("leaves out and counts a profile it would have to migrate", async () => {
    const before = (await mockBridge.readState()).state;
    const restored = await mockBridge.importBackup(await backupWith([flat]), "merge");
    expect(restored.skippedProfiles).toBe(1);
    expect(restored.state.profiles).toEqual(before.profiles);
  });

  it("applies an import intent the way the backend does, dropping a stale profile", async () => {
    const before = (await mockBridge.readState()).state;
    try {
      const vlessBase = emptyProfile("vless") as ProfileOf<"vless">;
      const validNew: ProfileOf<"vless"> = {
        ...vlessBase,
        meta: { ...vlessBase.meta, id: "valid-new", remarks: "Valid New", groupId: "g-main" },
        endpoint: { ...vlessBase.endpoint, address: "9.9.9.9", port: 443 },
        uuid: "u-valid-new",
      };
      const incoming = await backupWith([flat, validNew]);
      const next = await mutateState({ kind: "importBackup", incoming, mode: "merge" });
      expect(next.profiles.some((p) => p.meta.id === "valid-new")).toBe(true);
      expect(next.profiles.some((p) => p.meta.id === "t1")).toBe(false);
      expect(next.profiles).toHaveLength(before.profiles.length + 1);
    } finally {
      await mutateState({
        kind: "replaceState",
        state: { ...before, schemaVersion: 0 } as AppState_Serialize,
      });
    }
  });

  it("refuses a backup written by a newer schema", async () => {
    const before = (await mockBridge.readState()).state;
    const incoming = { ...(await backupWith([])), schemaVersion: SCHEMA_VERSION + 1 };
    await expect(mutateState({ kind: "importBackup", incoming, mode: "merge" })).rejects.toThrow(
      "newer app version",
    );
    expect((await mockBridge.readState()).state.profiles).toEqual(before.profiles);
  });

  it("lets two overlapping mutations both land", async () => {
    const before = (await mockBridge.readState()).state;
    try {
      const [first, second] = await Promise.all([
        mutateState({ kind: "ensureGroup", id: "g-one", name: "One", subId: null }),
        mutateState({ kind: "ensureGroup", id: "g-two", name: "Two", subId: null }),
      ]);
      // The first intent's reply cannot know about the second; the second runs on top
      // of it, and the state keeps both.
      expect(first.groups.some((g) => g.id === "g-one")).toBe(true);
      expect(first.groups.some((g) => g.id === "g-two")).toBe(false);
      expect(second.groups.map((g) => g.id)).toEqual(expect.arrayContaining(["g-one", "g-two"]));
      const after = (await mockBridge.readState()).state;
      expect(after.groups.map((g) => g.id)).toEqual(expect.arrayContaining(["g-one", "g-two"]));
    } finally {
      await mutateState({
        kind: "replaceState",
        state: { ...before, schemaVersion: 0 } as AppState_Serialize,
      });
    }
  });

  it("exports unpinned profile and refuses pinned tuic or spki profile", async () => {
    const tuicBase = emptyProfile("tuic") as ProfileOf<"tuic">;
    const unpinnedTuic: ProfileOf<"tuic"> = {
      ...tuicBase,
      meta: { ...tuicBase.meta, id: "t1", remarks: "TuicNode" },
      endpoint: { ...tuicBase.endpoint, address: "1.2.3.4", port: 443 },
    };
    expect(await mockBridge.buildShareLink(unpinnedTuic)).toContain("tuic://");

    const pinnedTuic: ProfileOf<"tuic"> = {
      ...unpinnedTuic,
      meta: { ...unpinnedTuic.meta, id: "t2", remarks: "PinnedTuic" },
      tls: { ...unpinnedTuic.tls, pcs: "abcdef" },
    };
    await expect(mockBridge.buildShareLink(pinnedTuic)).rejects.toThrow(
      "tuic share links do not support TLS pinning",
    );

    const vlessBase = emptyProfile("vless") as ProfileOf<"vless">;
    const spkiVless: ProfileOf<"vless"> = {
      ...vlessBase,
      meta: { ...vlessBase.meta, id: "v1", remarks: "SpkiVless" },
      endpoint: { ...vlessBase.endpoint, address: "1.2.3.4", port: 443 },
      tls: { ...vlessBase.tls, security: "tls", pcs: "abcdef", pcsKind: "spki" },
    };
    await expect(mockBridge.buildShareLink(spkiVless)).rejects.toThrow(
      "vless share links do not support public key (SPKI) pinning",
    );
  });

  it("uses the same effective pin and validation as share export", async () => {
    const validPin = "0123456789abcdef".repeat(4);
    const vlessBase = emptyProfile("vless") as ProfileOf<"vless">;
    const malformedVless: ProfileOf<"vless"> = {
      ...vlessBase,
      meta: { ...vlessBase.meta, id: "v2", remarks: "Malformed" },
      endpoint: { ...vlessBase.endpoint, address: "1.2.3.4", port: 443 },
      tls: { ...vlessBase.tls, security: "tls", pcs: "bad", pcsKind: "cert" },
    };
    await expect(mockBridge.buildShareLink(malformedVless)).rejects.toThrow(
      "vless share link has an unreadable TLS pin",
    );

    const noncanonicalVless: ProfileOf<"vless"> = {
      ...malformedVless,
      tls: { ...malformedVless.tls, security: "tls", pcs: `${"A".repeat(42)}B=`, pcsKind: "cert" },
    };
    await expect(mockBridge.buildShareLink(noncanonicalVless)).rejects.toThrow(
      "vless share link has an unreadable TLS pin",
    );

    const prefixedBase64: ProfileOf<"vless"> = {
      ...malformedVless,
      tls: {
        ...malformedVless.tls,
        security: "tls",
        pcs: `sha256- ${"A".repeat(43)}=`,
        pcsKind: "cert",
      },
    };
    await expect(mockBridge.buildShareLink(prefixedBase64)).resolves.toContain("vless://");

    const dormantLeaf: ProfileOf<"vless"> = {
      ...malformedVless,
      meta: { ...malformedVless.meta, id: "v3", remarks: "Dormant" },
      tls: { ...malformedVless.tls, security: "none", pcs: validPin, pcsKind: "leafcert" },
    };
    await expect(mockBridge.buildShareLink(dormantLeaf)).resolves.toContain("vless://");

    const hysteriaBase = emptyProfile("hysteria2") as ProfileOf<"hysteria2">;
    const hysteria: ProfileOf<"hysteria2"> = {
      ...hysteriaBase,
      meta: { ...hysteriaBase.meta, id: "h1", remarks: "Hysteria" },
      endpoint: { ...hysteriaBase.endpoint, address: "1.2.3.4", port: 443 },
      pinSha256: validPin,
      tls: { ...hysteriaBase.tls, security: "none", pcs: validPin, pcsKind: "leafcert" },
    };
    await expect(mockBridge.buildShareLink(hysteria)).resolves.toContain("hysteria2://");

    const shadowtlsBase = emptyProfile("shadowtls") as ProfileOf<"shadowtls">;
    const shadowtls: ProfileOf<"shadowtls"> = {
      ...shadowtlsBase,
      meta: { ...shadowtlsBase.meta, id: "s1", remarks: "ShadowTLS" },
      endpoint: { ...shadowtlsBase.endpoint, address: "1.2.3.4", port: 443 },
      tls: { ...shadowtlsBase.tls, security: "none", pcs: validPin, pcsKind: "cert" },
    };
    await expect(mockBridge.buildShareLink(shadowtls)).rejects.toThrow(
      "shadowtls share links do not support TLS pinning",
    );
  });

  it("resolves route assignments and subscription ownership from mock state", async () => {
    const before = (await mockBridge.readState()).state;
    try {
      const next = await mutateState({
        kind: "ensureGroup",
        id: "g-prov",
        name: "  Provider  ",
        subId: "s-test",
      });
      expect(next.groups.some((g) => g.id === "g-prov" && g.name === "Provider")).toBe(true);

      const reused = await mutateState({
        kind: "ensureGroup",
        id: "g-dup",
        name: "provider",
        subId: "s-other",
      });
      expect(reused.groups.some((g) => g.id === "g-dup")).toBe(false);

      const assignments = await mockBridge.resolveRoutes();
      for (const p of reused.profiles) {
        expect(assignments[p.meta.id]).toBeDefined();
      }

      const ownership = await mockBridge.subOwnership("missing-sub");
      expect(ownership).toEqual({ emptyOwnedGroup: null, providerConfigCount: 0 });
    } finally {
      await mutateState({
        kind: "replaceState",
        state: { ...before, schemaVersion: 0 } as AppState_Serialize,
      });
    }
  });

  it("handles __proto__ profile IDs, Rust whitespace trimming, empty sourceSubId, immutable legacy routes, and duplicate profile IDs", async () => {
    const before = (await mockBridge.readState()).state;
    try {
      const vlessBase = emptyProfile("vless") as ProfileOf<"vless">;
      const protoProfile: ProfileOf<"vless"> = {
        ...vlessBase,
        meta: { ...vlessBase.meta, id: "__proto__", remarks: "Proto", groupId: "g-main" },
        endpoint: { ...vlessBase.endpoint, address: "1.2.3.4", port: 443 },
        uuid: "u1",
      };
      const assignments = await resolveRouteAssignments([protoProfile], before.routes);
      expect(Object.keys(assignments)).toEqual(["__proto__"]);
      expect(Object.entries(assignments)).toEqual([
        ["__proto__", { routeId: "route-default", reason: "default" }],
      ]);
      expect(Object.getOwnPropertyDescriptor(assignments, "__proto__")?.value).toEqual({
        routeId: "route-default",
        reason: "default",
      });

      const inputRoutes = [...before.routes];
      const initialBlocks = [...(inputRoutes[0].blocks ?? [])];
      const normalized = await normalizeRoutes({
        ...before,
        routes: inputRoutes,
        routingRules: [
          {
            id: "r1",
            remarks: "",
            enabled: true,
            outboundTag: "direct",
            domain: ["example.com"],
            ip: null,
            port: null,
            network: null,
            protocol: null,
            process: null,
            packageName: null,
            sourceIp: null,
          },
        ],
      });
      expect(inputRoutes[0].blocks).toEqual(initialBlocks);
      expect(normalized.routes[0].blocks).toHaveLength(initialBlocks.length + 1);

      let state = await applyMutation(before, {
        kind: "ensureGroup",
        id: "g-prov",
        name: "Provider",
        subId: null,
      });
      state = await applyMutation(state, {
        kind: "ensureGroup",
        id: "g-bom",
        name: "\uFEFFProvider",
        subId: null,
      });
      expect(state.groups.some((g) => g.id === "g-bom")).toBe(true);
      const unchanged = await applyMutation(state, {
        kind: "ensureGroup",
        id: "g-ws",
        name: " \t\n ",
        subId: null,
      });
      expect(unchanged.groups).toHaveLength(state.groups.length);

      const withEmptyOwner = {
        ...state,
        ruleBlocks: [
          {
            id: "b-empty-owner",
            name: "Pkg",
            rules: [],
            sourceSubId: "",
          },
        ],
      };
      const imported = await applyMutation(withEmptyOwner, {
        kind: "importRoutePackage",
        id: "r-pkg",
        package: {
          name: "Pkg Route",
          finalOutbound: "proxy",
          blocks: [{ name: "Pkg", rules: [], enabled: true }],
        },
      });
      expect(imported.ruleBlocks).toHaveLength(2);
      expect(imported.routes.find((r) => r.id === "r-pkg")?.blocks).toEqual([
        { blockId: "block", enabled: true },
      ]);

      const p1: ProfileOf<"vless"> = {
        ...vlessBase,
        meta: { ...vlessBase.meta, id: "dup-1", remarks: "One", groupId: "g-main" },
        endpoint: { ...vlessBase.endpoint, address: "1.2.3.4", port: 443 },
        uuid: "u1",
      };
      const withP1 = await applyMutation(before, { kind: "addProfiles", profiles: [p1] });
      await expect(
        applyMutation(withP1, {
          kind: "addProfiles",
          profiles: [{ ...p1, meta: { ...p1.meta, groupId: "g-other" } }],
        }),
      ).rejects.toThrow("duplicate profile id: dup-1");
      await expect(
        applyMutation(before, {
          kind: "replaceState",
          state: { ...before, profiles: [p1, p1], schemaVersion: 0 } as AppState_Serialize,
        }),
      ).rejects.toThrow("duplicate profile id: dup-1");
      await expect(
        applyMutation(withP1, {
          kind: "cloneProfile",
          id: "dup-1",
          newId: "dup-1",
          remarks: "Copy",
        }),
      ).rejects.toThrow("duplicate profile id: dup-1");
      await expect(
        applyMutation(before, {
          kind: "importBackup",
          mode: "merge",
          incoming: { ...before, profiles: [p1, p1], schemaVersion: 0 } as AppState_Serialize,
        }),
      ).rejects.toThrow("duplicate profile id: dup-1");
      await expect(
        mutateState({
          kind: "cloneProfile",
          id: before.profiles[0].meta.id,
          newId: before.profiles[0].meta.id,
          remarks: "Copy",
        }),
      ).rejects.toThrow(`duplicate profile id: ${before.profiles[0].meta.id}`);

      // Duplicate profile IDs keep the first route assignment (matching Rust route_for).
      const dupFirst: ProfileOf<"vless"> = {
        ...vlessBase,
        meta: { ...vlessBase.meta, id: "dup-route", remarks: "First", groupId: "g-main" },
        endpoint: { ...vlessBase.endpoint, address: "1.2.3.4", port: 443 },
        uuid: "u1",
      };
      const dupSecond: ProfileOf<"vless"> = {
        ...vlessBase,
        meta: { ...vlessBase.meta, id: "dup-route", remarks: "Second", groupId: "g-team" },
        endpoint: { ...vlessBase.endpoint, address: "1.2.3.5", port: 443 },
        uuid: "u2",
      };
      const dupAssignments = await resolveRouteAssignments(
        [dupFirst, dupSecond],
        [
          ...before.routes,
          {
            id: "r-team",
            name: "Team",
            enabled: true,
            profiles: [],
            groups: ["g-team"],
            blocks: [],
            finalOutbound: "proxy",
            sourceSubId: null,
          },
        ],
      );
      expect(dupAssignments["dup-route"]).toEqual({
        routeId: "route-default",
        reason: "default",
      });

      // Duplicate profile IDs keep the first absent route when the first entry has no route.
      const absentAssignments = await resolveRouteAssignments(
        [dupFirst, dupSecond],
        [
          {
            id: "r-team",
            name: "Team",
            enabled: true,
            profiles: [],
            groups: ["g-team"],
            blocks: [],
            finalOutbound: "proxy",
            sourceSubId: null,
          },
        ],
      );
      expect(absentAssignments["dup-route"]).toBeUndefined();

      // Unnormalized state with a profile listed on a disabled default route reports "default"
      // fallback, while an enabled default route pin reports "profile".
      const disabledDefaultAssignments = await resolveRouteAssignments(
        [dupFirst],
        [
          {
            ...before.routes[0],
            enabled: false,
            profiles: ["dup-route"],
          },
        ],
      );
      expect(disabledDefaultAssignments["dup-route"]).toEqual({
        routeId: "route-default",
        reason: "default",
      });
      const enabledDefaultAssignments = await resolveRouteAssignments(
        [dupFirst],
        [
          {
            ...before.routes[0],
            enabled: true,
            profiles: ["dup-route"],
          },
        ],
      );
      expect(enabledDefaultAssignments["dup-route"]).toEqual({
        routeId: "route-default",
        reason: "profile",
      });

      // importBackup allows duplicate entries for already-existing profile IDs (discarded on restore)
      // while still rejecting duplicate IDs among newly added profiles, including in merge mode
      // when the first entry matches an existing profile by identity.
      const newProfile: ProfileOf<"vless"> = {
        ...vlessBase,
        meta: { ...vlessBase.meta, id: "new-unique", remarks: "New", groupId: "g-main" },
        endpoint: { ...vlessBase.endpoint, address: "9.9.9.9", port: 443 },
        uuid: "u-new",
      };
      const restored = await applyMutation(before, {
        kind: "importBackup",
        mode: "replace",
        incoming: {
          ...before,
          profiles: [before.profiles[0], before.profiles[0], newProfile],
          schemaVersion: 0,
        } as AppState_Serialize,
      });
      const existingMatches = restored.profiles.filter(
        (p) => p.meta.id === before.profiles[0].meta.id,
      );
      expect(existingMatches).toHaveLength(1);
      expect(existingMatches[0]).toEqual(before.profiles[0]);
      expect(restored.profiles.some((p) => p.meta.id === "new-unique")).toBe(true);
      await expect(
        applyMutation(before, {
          kind: "importBackup",
          mode: "replace",
          incoming: {
            ...before,
            profiles: [before.profiles[0], newProfile, newProfile],
            schemaVersion: 0,
          } as AppState_Serialize,
        }),
      ).rejects.toThrow("duplicate profile id: new-unique");
      const sameIdentityDup = {
        ...before.profiles[0],
        meta: { ...before.profiles[0].meta, id: "dup-after-identity" },
      } as Profile;
      const distinctDup = {
        ...newProfile,
        meta: { ...newProfile.meta, id: "dup-after-identity" },
      } as Profile;
      await expect(
        applyMutation(before, {
          kind: "importBackup",
          mode: "merge",
          incoming: {
            ...before,
            profiles: [sameIdentityDup, distinctDup],
            schemaVersion: 0,
          } as AppState_Serialize,
        }),
      ).rejects.toThrow("duplicate profile id: dup-after-identity");
    } finally {
      await mutateState({
        kind: "replaceState",
        state: { ...before, schemaVersion: 0 } as AppState_Serialize,
      });
    }
  });

  it("preserves state.activeId on stop and rejects port collisions in mutate and importBackup", async () => {
    const before = (await mockBridge.readState()).state;
    try {
      const targetId = before.profiles[0].meta.id;
      await mockBridge.start(targetId);
      await mutateState({
        kind: "setSettings",
        settings: { ...before.settings, localSocksPort: 10808, localHttpPort: 10809 },
      });
      expect((await mockBridge.status()).pendingRestart).toBe(true);

      const stopped = await mockBridge.stop();
      expect(stopped.state).toBe("stopped");
      expect(stopped.activeId).toBeNull();
      expect(stopped.pendingRestart).toBe(false);
      expect((await mockBridge.readState()).state.activeId).toBe(targetId);

      const restarted = await mockBridge.restart();
      expect(restarted.state).toBe("connected");
      expect(restarted.activeId).toBe(targetId);

      const collidingSettings = {
        ...before.settings,
        localSocksPort: 10808,
        localHttpPort: 10808,
      };
      await expect(
        mutateState({ kind: "setSettings", settings: collidingSettings }),
      ).rejects.toThrow("SOCKS and HTTP ports are both 10808");

      const collidingBackup = {
        ...before,
        settings: collidingSettings,
        schemaVersion: 0,
      } as AppState_Serialize;
      await expect(mockBridge.importBackup(collidingBackup, "replace")).rejects.toThrow(
        "SOCKS and HTTP ports are both 10808",
      );

      // An existing SOCKS/HTTP collision must not mask a newly introduced PAC collision
      // when PAC is enabled, while leaving PAC disabled allows unrelated PAC port edits.
      const existingCollisionState = {
        ...before,
        settings: {
          ...before.settings,
          localSocksPort: 10808,
          localHttpPort: 10808,
          localPacPort: 10811,
        },
      };
      const addedPacCollision = {
        ...existingCollisionState.settings,
        localPacPort: 10808,
      };
      await expect(
        applyMutation(
          existingCollisionState,
          { kind: "setSettings", settings: addedPacCollision },
          true,
        ),
      ).rejects.toThrow("SOCKS and PAC ports are both 10808");
      await expect(
        applyMutation(
          existingCollisionState,
          { kind: "setSettings", settings: addedPacCollision },
          false,
        ),
      ).resolves.toBeDefined();
      await expect(
        applyMutation(
          existingCollisionState,
          {
            kind: "setSettings",
            settings: {
              ...existingCollisionState.settings,
              localSocksPort: 10809,
              localHttpPort: 10809,
            },
          },
          false,
        ),
      ).rejects.toThrow("SOCKS and HTTP ports are both 10809");
    } finally {
      await mockBridge.stop();
      await mutateState({
        kind: "replaceState",
        state: { ...before, schemaVersion: 0 } as AppState_Serialize,
      });
    }
  });

  it("reconciles serviceState.activeId across applySubscription replacement, disappearance, via change, and unrelated profiles", async () => {
    const before = (await mockBridge.readState()).state;
    const vlessBase = emptyProfile("vless") as ProfileOf<"vless">;
    const trojanBase = emptyProfile("trojan") as ProfileOf<"trojan">;
    const subUrl = "https://sub.example/test";
    const tag = subUrl.slice(0, 20);
    const sub = {
      id: "s-reconcile",
      remarks: "Reconcile",
      url: subUrl,
      enabled: true,
      groupId: "g-main",
      autoUpdate: false,
      interval: 360,
      allowInsecure: false,
      userAgent: "",
      filter: "",
      updateMode: "auto" as const,
      lastUpdated: "",
      count: 0,
      lastError: null,
      prevProfile: null,
      nextProfile: null,
      provider: null,
      manualTitle: false,
      providerIntervalHours: null,
      intervalOverride: false,
      requestTimeoutSecs: null,
      bodyEncrypted: false,
      warnings: [],
      lastErrorKind: null,
      request: {},
      client: "happ" as const,
      pendingChanges: [],
      decisions: [],
      audit: [],
      fallbackUrl: null,
      insecureByProvider: false,
      allowProviderConfigs: false,
    };
    const oldSubProfile: ProfileOf<"vless"> = {
      ...vlessBase,
      meta: {
        ...vlessBase.meta,
        id: "p-sub-old",
        remarks: `Fetched #1 (${tag})`,
        groupId: "g-main",
        subId: sub.id,
      },
      endpoint: { ...vlessBase.endpoint, address: "old.example.com", port: 443 },
      uuid: "u-old",
    };
    const goneSubProfile: ProfileOf<"trojan"> = {
      ...trojanBase,
      meta: {
        ...trojanBase.meta,
        id: "p-sub-gone",
        remarks: "Removed Node",
        groupId: "g-main",
        subId: sub.id,
      },
      endpoint: { ...trojanBase.endpoint, address: "gone.example.com", port: 443 },
      password: "pw",
    };
    const manualProfile: ProfileOf<"vless"> = {
      ...vlessBase,
      meta: {
        ...vlessBase.meta,
        id: "p-manual",
        remarks: "Manual",
        groupId: "g-main",
        subId: null,
      },
      endpoint: { ...vlessBase.endpoint, address: "manual.example.com", port: 443 },
      uuid: "u-manual",
    };
    const chainedManual: ProfileOf<"vless"> = {
      ...manualProfile,
      meta: {
        ...manualProfile.meta,
        id: "p-chained",
        remarks: "Chained",
        via: "p-sub-old",
      },
    };

    try {
      // 1. Replaced active subscription profile restarts on the replacement id.
      await mutateState({
        kind: "replaceState",
        state: {
          ...before,
          subscriptions: [sub],
          profiles: [oldSubProfile, manualProfile],
          activeId: oldSubProfile.meta.id,
          schemaVersion: 0,
        } as AppState_Serialize,
      });
      await mockBridge.start(oldSubProfile.meta.id);
      const afterReplace = (await mockBridge.applySubscription(sub.id)).state;
      expect(afterReplace.activeId).toBeTruthy();
      expect(afterReplace.activeId).not.toBe(oldSubProfile.meta.id);
      expect(await mockBridge.status()).toMatchObject({
        state: "connected",
        activeId: afterReplace.activeId,
      });

      // 2. Disappeared running subscription profile stops the service.
      await mutateState({
        kind: "replaceState",
        state: {
          ...before,
          subscriptions: [sub],
          profiles: [goneSubProfile, manualProfile],
          activeId: goneSubProfile.meta.id,
          schemaVersion: 0,
        } as AppState_Serialize,
      });
      await mockBridge.start(goneSubProfile.meta.id);
      const afterGone = (await mockBridge.applySubscription(sub.id)).state;
      expect(afterGone.activeId).toBeNull();
      expect(await mockBridge.status()).toMatchObject({
        state: "stopped",
        activeId: null,
      });

      // 3. Unrelated running profile stays connected without interruption or clearing pendingRestart.
      await mutateState({
        kind: "replaceState",
        state: {
          ...before,
          subscriptions: [sub],
          profiles: [oldSubProfile, manualProfile],
          activeId: manualProfile.meta.id,
          schemaVersion: 0,
        } as AppState_Serialize,
      });
      await mockBridge.start(manualProfile.meta.id);
      await mutateState({
        kind: "setSettings",
        settings: { ...before.settings, fragment: !before.settings.fragment },
      });
      expect((await mockBridge.status()).pendingRestart).toBe(true);
      (await mockBridge.applySubscription(sub.id)).state;
      expect(await mockBridge.status()).toMatchObject({
        state: "connected",
        activeId: manualProfile.meta.id,
        pendingRestart: true,
      });

      // 4. Running profile whose via hop was replaced restarts on itself, clears pendingRestart,
      // and preserves a distinct saved state.activeId.
      await mutateState({
        kind: "replaceState",
        state: {
          ...before,
          subscriptions: [sub],
          profiles: [oldSubProfile, manualProfile, chainedManual],
          activeId: chainedManual.meta.id,
          schemaVersion: 0,
        } as AppState_Serialize,
      });
      await mockBridge.start(chainedManual.meta.id);
      await mutateState({
        kind: "setSettings",
        settings: { ...before.settings, fragment: !before.settings.fragment },
      });
      await mutateState({ kind: "setActive", id: manualProfile.meta.id });
      expect((await mockBridge.status()).pendingRestart).toBe(true);
      const afterVia = (await mockBridge.applySubscription(sub.id)).state;
      const updatedChained = afterVia.profiles.find((p) => p.meta.id === chainedManual.meta.id);
      expect(updatedChained?.meta.via).toBeTruthy();
      expect(updatedChained?.meta.via).not.toBe(oldSubProfile.meta.id);
      expect(afterVia.activeId).toBe(manualProfile.meta.id);
      expect(await mockBridge.status()).toMatchObject({
        state: "connected",
        activeId: chainedManual.meta.id,
        pendingRestart: false,
      });

      // 5. A running subscription profile that is not the saved selection restarts on its
      // own replacement, and the saved selection stays what the WASM refresh made it.
      await mutateState({
        kind: "replaceState",
        state: {
          ...before,
          subscriptions: [sub],
          profiles: [oldSubProfile, manualProfile],
          activeId: manualProfile.meta.id,
          schemaVersion: 0,
        } as AppState_Serialize,
      });
      await mockBridge.start(oldSubProfile.meta.id);
      // The saved selection moves elsewhere while the subscription profile keeps running.
      await mutateState({ kind: "setActive", id: manualProfile.meta.id });
      const afterRunningReplace = (await mockBridge.applySubscription(sub.id)).state;
      const runningReplacement = afterRunningReplace.profiles.find((p) =>
        p.meta.remarks.startsWith("Fetched #1"),
      );
      expect(runningReplacement).toBeDefined();
      expect(afterRunningReplace.activeId).toBe(manualProfile.meta.id);
      expect(await mockBridge.status()).toMatchObject({
        state: "connected",
        activeId: runningReplacement?.meta.id,
      });
    } finally {
      await mockBridge.stop();
      await mutateState({
        kind: "replaceState",
        state: { ...before, schemaVersion: 0 } as AppState_Serialize,
      });
    }
  }, 15_000);

  it("writes the intent it was handed, even if the caller mutates it afterwards", async () => {
    const before = (await mockBridge.readState()).state;
    try {
      const ids = [before.profiles[0].meta.id];
      const pending = mutateState({ kind: "removeProfiles", ids });
      ids[0] = "someone-else";
      const next = await pending;
      expect(next.profiles.some((p) => p.meta.id === before.profiles[0].meta.id)).toBe(false);
    } finally {
      await mutateState({
        kind: "replaceState",
        state: { ...before, schemaVersion: 0 } as AppState_Serialize,
      });
    }
  });

  it("imports the backup it was handed, even if the caller mutates it while queued", async () => {
    const before = (await mockBridge.readState()).state;
    try {
      // The import queues behind this edit, so the caller has time to change the backup.
      const blocker = mutateState({
        kind: "ensureGroup",
        id: "g-blocker",
        name: "Blocker",
        subId: null,
      });
      const backup = {
        ...before,
        profiles: [before.profiles[0]],
        groups: [
          { id: "g-main", name: "Main" },
          { id: "g-imported", name: "Imported" },
        ],
        schemaVersion: 0,
      } as AppState_Serialize;
      const pending = mockBridge.importBackup(backup, "replace");
      backup.groups = [];
      backup.profiles = [];
      await blocker;
      const restored = await pending;
      // The clone's content landed: the import did not see the emptied backup.
      expect(restored.state.groups.map((g) => g.id)).toContain("g-imported");
      expect(restored.state.profiles).toHaveLength(before.profiles.length);
    } finally {
      await mutateState({
        kind: "replaceState",
        state: { ...before, schemaVersion: 0 } as AppState_Serialize,
      });
    }
  });

  it("returns a detached state from importBackup", async () => {
    const before = (await mockBridge.readState()).state;
    try {
      const backup = {
        ...before,
        activeId: before.profiles[0].meta.id,
        schemaVersion: 0,
      } as AppState_Serialize;
      const restored = await mockBridge.importBackup(backup, "replace");
      const originalRemarks = restored.state.profiles[0].meta.remarks;
      const originalPort = restored.state.settings.localSocksPort;

      restored.state.activeId = "mutated-by-caller";
      restored.state.profiles[0].meta.remarks = "Mutated By Caller";
      restored.state.settings.localSocksPort = 19999;

      const internalAfterCallerEdit = (await mockBridge.readState()).state;
      expect(internalAfterCallerEdit.activeId).toBe(before.profiles[0].meta.id);
      expect(internalAfterCallerEdit.profiles[0].meta.remarks).toBe(originalRemarks);
      expect(internalAfterCallerEdit.settings.localSocksPort).toBe(originalPort);

      const secondId = before.profiles[1]?.meta.id ?? before.profiles[0].meta.id;
      await mockBridge.start(secondId);
      expect(restored.state.activeId).toBe("mutated-by-caller");
    } finally {
      await mockBridge.stop();
      await mutateState({
        kind: "replaceState",
        state: { ...before, schemaVersion: 0 } as AppState_Serialize,
      });
    }
  });

  it("resolves CARGO_BUILD_TARGET_DIR and CARGO_TARGET_DIR to the same wasm path", () => {
    const repoRoot = resolve(__dirname, "../../../..");
    const fromTargetDir = wasmPath(repoRoot, { ...process.env, CARGO_TARGET_DIR: "custom-target" });
    const fromBuildTargetDir = wasmPath(repoRoot, {
      ...process.env,
      CARGO_TARGET_DIR: undefined,
      CARGO_BUILD_TARGET_DIR: "custom-target",
    });
    expect(fromTargetDir).toBe(fromBuildTargetDir);
    expect(fromTargetDir).toBe(
      resolve(repoRoot, "custom-target/wasm32-unknown-unknown/release/kasumi_wasm.wasm"),
    );

    const failingExec = () => {
      throw new Error("cargo unavailable");
    };
    const expectedFallback = resolve(
      repoRoot,
      "fallback-target/wasm32-unknown-unknown/release/kasumi_wasm.wasm",
    );
    const fromFallbackTargetDir = resolveCargoWasmPath(
      repoRoot,
      { CARGO_TARGET_DIR: "fallback-target" },
      { execFileSync: failingExec, resolve },
    );
    const fromFallbackBuildTargetDir = resolveCargoWasmPath(
      repoRoot,
      { CARGO_BUILD_TARGET_DIR: "fallback-target" },
      { execFileSync: failingExec, resolve },
    );
    expect(fromFallbackTargetDir).toBe(expectedFallback);
    expect(fromFallbackBuildTargetDir).toBe(expectedFallback);
  });

  it("honors dedupOnUpdate in applySubscriptionProfiles", async () => {
    const before = (await mockBridge.readState()).state;
    const trojanBase = emptyProfile("trojan") as ProfileOf<"trojan">;
    const sub = {
      id: "s-dedup",
      remarks: "Dedup",
      url: "https://sub.example/dedup",
      enabled: true,
      groupId: "g-main",
      autoUpdate: false,
      interval: 360,
      allowInsecure: false,
      userAgent: "",
      filter: "",
      updateMode: "auto" as const,
      lastUpdated: "",
      count: 0,
      lastError: null,
      prevProfile: null,
      nextProfile: null,
      provider: null,
      manualTitle: false,
      providerIntervalHours: null,
      intervalOverride: false,
      requestTimeoutSecs: null,
      bodyEncrypted: false,
      warnings: [],
      lastErrorKind: null,
      request: {},
      client: "happ" as const,
      pendingChanges: [],
      decisions: [],
      audit: [],
      fallbackUrl: null,
      insecureByProvider: false,
      allowProviderConfigs: false,
    };
    const dupA: ProfileOf<"trojan"> = {
      ...trojanBase,
      meta: { ...trojanBase.meta, id: "dup-a", remarks: "Dup A", groupId: "g-main" },
      endpoint: { ...trojanBase.endpoint, address: "dup.example.com", port: 443 },
      password: "pw",
    };
    const dupB: ProfileOf<"trojan"> = {
      ...trojanBase,
      meta: { ...trojanBase.meta, id: "dup-b", remarks: "Dup B", groupId: "g-main" },
      endpoint: { ...trojanBase.endpoint, address: "dup.example.com", port: 443 },
      password: "pw",
    };
    const baseState = {
      ...before,
      subscriptions: [sub],
      profiles: [],
      activeId: null,
    };

    const deduped = await applySubscriptionProfiles(
      { ...baseState, settings: { ...before.settings, dedupOnUpdate: true } },
      sub.id,
      [dupA, dupB],
      "2026-06-14T00:00:00Z",
    );
    expect(deduped.profiles).toHaveLength(1);

    const keptBoth = await applySubscriptionProfiles(
      { ...baseState, settings: { ...before.settings, dedupOnUpdate: false } },
      sub.id,
      [dupA, dupB],
      "2026-06-14T00:00:00Z",
    );
    expect(keptBoth.profiles).toHaveLength(2);
  });

  it("rejects a queued start when an overlapping subscription refresh removes the profile", async () => {
    const before = (await mockBridge.readState()).state;
    const vlessBase = emptyProfile("vless") as ProfileOf<"vless">;
    const trojanBase = emptyProfile("trojan") as ProfileOf<"trojan">;
    const sub = {
      id: "s-race",
      remarks: "Race",
      url: "https://sub.example/race",
      enabled: true,
      groupId: "g-main",
      autoUpdate: false,
      interval: 360,
      allowInsecure: false,
      userAgent: "",
      filter: "",
      updateMode: "auto" as const,
      lastUpdated: "",
      count: 0,
      lastError: null,
      prevProfile: null,
      nextProfile: null,
      provider: null,
      manualTitle: false,
      providerIntervalHours: null,
      intervalOverride: false,
      requestTimeoutSecs: null,
      bodyEncrypted: false,
      warnings: [],
      lastErrorKind: null,
      request: {},
      client: "happ" as const,
      pendingChanges: [],
      decisions: [],
      audit: [],
      fallbackUrl: null,
      insecureByProvider: false,
      allowProviderConfigs: false,
    };
    const goneSubProfile: ProfileOf<"trojan"> = {
      ...trojanBase,
      meta: {
        ...trojanBase.meta,
        id: "p-sub-gone",
        remarks: "Removed Node",
        groupId: "g-main",
        subId: sub.id,
      },
      endpoint: { ...trojanBase.endpoint, address: "gone.example.com", port: 443 },
      password: "pw",
    };
    const manualProfile: ProfileOf<"vless"> = {
      ...vlessBase,
      meta: {
        ...vlessBase.meta,
        id: "p-manual",
        remarks: "Manual",
        groupId: "g-main",
        subId: null,
      },
      endpoint: { ...vlessBase.endpoint, address: "manual.example.com", port: 443 },
      uuid: "u-manual",
    };

    try {
      await mutateState({
        kind: "replaceState",
        state: {
          ...before,
          subscriptions: [sub],
          profiles: [goneSubProfile, manualProfile],
          activeId: manualProfile.meta.id,
          schemaVersion: 0,
        } as AppState_Serialize,
      });
      await mockBridge.start(manualProfile.meta.id);

      const refreshPromise = mockBridge.applySubscription(sub.id);
      const startPromise = mockBridge.start(goneSubProfile.meta.id);
      await expect(refreshPromise).resolves.toBeDefined();
      await expect(startPromise).rejects.toThrow(`profile not found: ${goneSubProfile.meta.id}`);

      expect((await mockBridge.readState()).state.activeId).toBe(manualProfile.meta.id);
      expect(await mockBridge.status()).toMatchObject({
        state: "connected",
        activeId: manualProfile.meta.id,
      });
    } finally {
      await mockBridge.stop();
      await mutateState({
        kind: "replaceState",
        state: { ...before, schemaVersion: 0 } as AppState_Serialize,
      });
    }
  });
});

describe("mockBridge proxy groups", () => {
  const identityOf = (p: Profile) => ({
    protocol: p.protocol,
    address: profileAddress(p),
    port: profilePort(p),
    remarks: p.meta.remarks,
  });

  it("runs a manual group live: verified switch lands, unavailable switch diverges, structural edits wait for restart", async () => {
    const before = (await mockBridge.readState()).state;
    const [pa, pb] = before.profiles;
    if (!pa || !pb) throw new Error("seed profiles missing");
    const group = {
      id: "pg-mock",
      name: "Mock group",
      engine: "xray" as const,
      origin: { kind: "user" as const },
      mode: "manual" as const,
      membership: { kind: "explicit" as const },
      members: [
        { key: "k-a", profileId: pa.meta.id, identity: identityOf(pa), sourceTag: null },
        { key: "k-b", profileId: pb.meta.id, identity: identityOf(pb), sourceTag: null },
        {
          // Withdrawn rows never enter a build, so the launch compiles; the
          // member stays listed as withdrawn for the switch-divergence below.
          key: "k-x",
          profileId: null,
          identity: { protocol: "custom" as const, address: "", port: null, remarks: "Gone" },
          sourceTag: null,
          withdrawn: true,
        },
      ],
      selectedMemberKey: "k-a",
      probeUrl: null,
      probeIntervalSecs: null,
    };
    try {
      await mutateState({ kind: "upsertProxyGroup", group });
      await mutateState({
        kind: "setActiveTarget",
        target: { kind: "proxyGroup", id: "pg-mock" },
      });

      const started = await mockBridge.start(undefined);
      expect(started.state).toBe("connected");
      expect(started.activeId).toBeNull();
      expect(started.proxyGroups).toHaveLength(1);
      expect(started.proxyGroups?.[0]).toMatchObject({
        groupId: "pg-mock",
        mode: "manual",
        desiredMemberKey: "k-a",
        effectiveMemberKey: "k-a",
        effectiveKnown: true,
      });
      expect(started.proxyGroups?.[0]?.members).toHaveLength(3);

      await mutateState({
        kind: "setProxyGroupMemberSelection",
        groupId: "pg-mock",
        memberKey: "k-b",
      });
      const switched = await mockBridge.status();
      expect(switched.proxyGroups?.[0]).toMatchObject({
        desiredMemberKey: "k-b",
        effectiveMemberKey: "k-b",
        error: null,
      });
      expect(switched.pendingRestart).toBe(false);

      await mutateState({
        kind: "setProxyGroupMemberSelection",
        groupId: "pg-mock",
        memberKey: "k-x",
      });
      const diverged = await mockBridge.status();
      expect(diverged.proxyGroups?.[0]?.desiredMemberKey).toBe("k-x");
      expect(diverged.proxyGroups?.[0]?.effectiveMemberKey).toBe("k-b");
      expect(diverged.proxyGroups?.[0]?.error).toContain("unavailable");
      expect(diverged.pendingRestart).toBe(false);

      await mutateState({
        kind: "upsertProxyGroup",
        group: { ...group, name: "Renamed", selectedMemberKey: "k-b" },
      });
      expect((await mockBridge.status()).pendingRestart).toBe(true);
    } finally {
      await mockBridge.stop();
      await mutateState({
        kind: "replaceState",
        state: { ...before, schemaVersion: 0 } as AppState_Serialize,
      });
    }
  });

  it("resolves dynamic membership through Rust/WASM like the real backend", async () => {
    const before = (await mockBridge.readState()).state;
    const resolved = await mockBridge.resolveProxyGroupMembers(
      {
        ...before,
        proxyGroups: [
          ...(before.proxyGroups ?? []).filter((g) => g.id !== "pg-dyn"),
          {
            id: "pg-dyn",
            name: "Dyn",
            engine: "xray",
            origin: { kind: "user" },
            mode: "manual",
            membership: { kind: "folder", folderIds: ["g-main"], filter: null },
            members: [],
            selectedMemberKey: null,
            probeUrl: null,
            probeIntervalSecs: null,
          },
        ],
      },
      "pg-dyn",
    );
    const inMain = before.profiles.filter((p) => p.meta.groupId === "g-main");
    expect(resolved.members.length).toBeLessThanOrEqual(inMain.length);
    expect(resolved.members.every((m) => m.profileId != null)).toBe(true);
    await expect(
      mockBridge.resolveProxyGroupMembers(
        {
          ...before,
          proxyGroups: [
            {
              id: "pg-bad",
              name: "Bad",
              engine: "xray",
              origin: { kind: "user" },
              mode: "manual",
              membership: { kind: "folder", folderIds: ["g-missing"], filter: null },
              members: [],
              selectedMemberKey: null,
              probeUrl: null,
              probeIntervalSecs: null,
            },
          ],
        },
        "pg-bad",
      ),
    ).rejects.toThrow("folder not found");
  });

  it("reports Auto groups with no desired member and only a resolved effective member", async () => {
    const before = (await mockBridge.readState()).state;
    const [pa] = before.profiles;
    if (!pa) throw new Error("seed profiles missing");
    const gone = {
      key: "k-x",
      profileId: null,
      identity: { protocol: "custom" as const, address: "", port: null, remarks: "Gone" },
      sourceTag: null,
    };
    const autoGroup = (id: string, members: ProxyGroupMember_Serialize[]) => ({
      id,
      name: id,
      engine: "xray" as const,
      origin: { kind: "user" as const },
      mode: "autoLatency" as const,
      membership: { kind: "explicit" as const },
      members,
      selectedMemberKey: null,
      probeUrl: null,
      probeIntervalSecs: null,
    });
    try {
      // Only an unresolved member: no effective member may be invented.
      await mutateState({
        kind: "upsertProxyGroup",
        group: autoGroup("pg-auto-empty", [gone]),
      });
      await mutateState({
        kind: "setActiveTarget",
        target: { kind: "proxyGroup", id: "pg-auto-empty" },
      });
      // The shared plan rejects a launch whose only member never resolves:
      // startup propagates the compilation failure and settles stopped,
      // instead of reporting an invented effective member.
      await expect(mockBridge.start(undefined)).rejects.toThrow();
      const settled = await mockBridge.status();
      expect(settled.state).toBe("stopped");
      expect(settled.runningTarget).toBeNull();
      expect(settled.proxyGroups).toEqual([]);

      // A withdrawn member first, a resolved one second: the effective
      // member is the resolved one, still with no desire beside it. (A merely
      // unresolved member would reject the launch above, like the backend.)
      await mockBridge.stop();
      await mutateState({
        kind: "upsertProxyGroup",
        group: autoGroup("pg-auto", [
          { ...gone, withdrawn: true },
          { key: "k-a", profileId: pa.meta.id, identity: identityOf(pa), sourceTag: null },
        ]),
      });
      await mutateState({
        kind: "setActiveTarget",
        target: { kind: "proxyGroup", id: "pg-auto" },
      });
      const started = await mockBridge.start(undefined);
      expect(started.proxyGroups?.[0]).toMatchObject({
        desiredMemberKey: null,
        effectiveMemberKey: "k-a",
        effectiveKnown: true,
      });
    } finally {
      await mockBridge.stop();
      await mutateState({
        kind: "replaceState",
        state: { ...before, schemaVersion: 0 } as AppState_Serialize,
      });
    }
  });

  it("does not materialize a group only an inactive route names", async () => {
    const before = (await mockBridge.readState()).state;
    const [pa, pb] = before.profiles;
    if (!pa || !pb) throw new Error("seed profiles missing");
    try {
      await mutateState({
        kind: "upsertProxyGroup",
        group: {
          id: "pg-inactive",
          name: "Inactive",
          engine: "xray",
          origin: { kind: "user" },
          mode: "manual",
          membership: { kind: "explicit" },
          members: [
            { key: "k-a", profileId: pa.meta.id, identity: identityOf(pa), sourceTag: null },
          ],
          selectedMemberKey: "k-a",
          probeUrl: null,
          probeIntervalSecs: null,
        },
      });
      const defaultRoute = before.routes[0];
      if (!defaultRoute) throw new Error("seed route missing");
      await mutateState({
        kind: "upsertRoute",
        route: {
          ...defaultRoute,
          id: "r-inactive",
          name: "Inactive",
          enabled: true,
          profiles: [pb.meta.id],
          groups: [],
          blocks: [],
          finalOutbound: "",
          finalTarget: { kind: "proxyGroup", id: "pg-inactive" },
          sourceSubId: null,
        },
      });
      await mutateState({
        kind: "setActiveTarget",
        target: { kind: "profile", id: pa.meta.id },
      });
      const started = await mockBridge.start(pa.meta.id);
      expect(started.runningTarget).toEqual({ kind: "profile", id: pa.meta.id });
      expect(started.proxyGroups?.map((g) => g.groupId)).not.toContain("pg-inactive");

      // A live switch against a non-materialized group changes nothing in the
      // running core's status.
      await mutateState({
        kind: "setProxyGroupMemberSelection",
        groupId: "pg-inactive",
        memberKey: "k-a",
      });
      expect((await mockBridge.status()).proxyGroups).toEqual([]);
    } finally {
      await mockBridge.stop();
      await mutateState({
        kind: "replaceState",
        state: { ...before, schemaVersion: 0 } as AppState_Serialize,
      });
    }
  });

  it("keeps the launched mode and members after a saved structural mode change", async () => {
    const before = (await mockBridge.readState()).state;
    const [pa] = before.profiles;
    if (!pa) throw new Error("seed profiles missing");
    const manual = {
      id: "pg-launched",
      name: "Launched",
      engine: "xray" as const,
      origin: { kind: "user" as const },
      mode: "manual" as const,
      membership: { kind: "explicit" as const },
      members: [{ key: "k-a", profileId: pa.meta.id, identity: identityOf(pa), sourceTag: null }],
      selectedMemberKey: "k-a",
      probeUrl: null,
      probeIntervalSecs: null,
    };
    try {
      await mutateState({ kind: "upsertProxyGroup", group: manual });
      await mutateState({
        kind: "setActiveTarget",
        target: { kind: "proxyGroup", id: "pg-launched" },
      });
      await mockBridge.start(undefined);

      // Saving the group as Auto is structural: until restart the core still
      // runs the launched Manual group, desire and all.
      await mutateState({
        kind: "upsertProxyGroup",
        group: { ...manual, mode: "autoLatency" as const, selectedMemberKey: null },
      });
      const status = await mockBridge.status();
      expect(status.pendingRestart).toBe(true);
      expect(status.proxyGroups?.[0]).toMatchObject({
        mode: "manual",
        desiredMemberKey: "k-a",
        effectiveMemberKey: "k-a",
      });
    } finally {
      await mockBridge.stop();
      await mutateState({
        kind: "replaceState",
        state: { ...before, schemaVersion: 0 } as AppState_Serialize,
      });
    }
  });

  const twoGroupSetup = async (
    before: Awaited<ReturnType<typeof mockBridge.readState>>["state"],
  ) => {
    const [pa, pb] = before.profiles;
    if (!pa || !pb) throw new Error("seed profiles missing");
    const member = (key: string, p: typeof pa) => ({
      key,
      profileId: p.meta.id,
      identity: identityOf(p),
      sourceTag: null,
    });
    const manualGroup = (id: string) => ({
      id,
      name: id,
      engine: "xray" as const,
      origin: { kind: "user" as const },
      mode: "manual" as const,
      membership: { kind: "explicit" as const },
      members: [member("k-a", pa), member("k-b", pb)],
      selectedMemberKey: "k-a",
      probeUrl: null,
      probeIntervalSecs: null,
    });
    const blockFor = (id: string, groupId: string) => ({
      id,
      name: id,
      sourceSubId: null,
      rules: [
        {
          id: `${id}-rule`,
          remarks: id,
          enabled: true,
          outboundTag: "",
          target: { kind: "proxyGroup", id: groupId } as const,
          domain: [`${id}.example`],
        },
      ],
    });
    await mutateState({
      kind: "setSettings",
      settings: { ...before.settings, routingMode: "rules" },
    });
    await mutateState({ kind: "upsertProxyGroup", group: manualGroup("pg-one") });
    await mutateState({ kind: "upsertProxyGroup", group: manualGroup("pg-two") });
    await mutateState({ kind: "upsertRuleBlock", block: blockFor("b-one", "pg-one") });
    await mutateState({ kind: "upsertRuleBlock", block: blockFor("b-two", "pg-two") });
    const defaultRoute = before.routes[0];
    if (!defaultRoute) throw new Error("seed route missing");
    await mutateState({
      kind: "upsertRoute",
      route: {
        ...defaultRoute,
        blocks: [
          { blockId: "b-one", enabled: true },
          { blockId: "b-two", enabled: true },
        ],
      },
    });
    await mutateState({
      kind: "setActiveTarget",
      target: { kind: "profile", id: pa.meta.id },
    });
    return { pa, pb };
  };

  it("preserves an untouched group's live-switched desire across a sibling switch", async () => {
    const before = (await mockBridge.readState()).state;
    try {
      const { pa } = await twoGroupSetup(before);
      const started = await mockBridge.start(pa.meta.id);
      expect(started.proxyGroups?.map((g) => g.groupId).sort()).toEqual(["pg-one", "pg-two"]);

      await mutateState({
        kind: "setProxyGroupMemberSelection",
        groupId: "pg-one",
        memberKey: "k-b",
      });
      await mutateState({
        kind: "setProxyGroupMemberSelection",
        groupId: "pg-two",
        memberKey: "k-b",
      });
      const status = await mockBridge.status();
      const one = status.proxyGroups?.find((g) => g.groupId === "pg-one");
      const two = status.proxyGroups?.find((g) => g.groupId === "pg-two");
      expect(one).toMatchObject({
        desiredMemberKey: "k-b",
        effectiveMemberKey: "k-b",
        effectiveKnown: true,
      });
      expect(two).toMatchObject({
        desiredMemberKey: "k-b",
        effectiveMemberKey: "k-b",
        effectiveKnown: true,
      });
    } finally {
      await mockBridge.stop();
      await mutateState({
        kind: "replaceState",
        state: { ...before, schemaVersion: 0 } as AppState_Serialize,
      });
    }
  });

  it("rejects a profile-root start whose active route reaches an unbuildable group", async () => {
    const before = (await mockBridge.readState()).state;
    try {
      const { pa } = await twoGroupSetup(before);
      // Break pg-one the way a restore can: a saved member whose profile no
      // longer exists and whose identity matches nothing (upsert validation
      // would reject the bogus id outright).
      const current = (await mockBridge.readState()).state;
      await mutateState({
        kind: "replaceState",
        state: {
          ...current,
          proxyGroups: (current.proxyGroups ?? []).map((g) =>
            g.id === "pg-one"
              ? {
                  ...g,
                  members: g.members.map((m) =>
                    m.key === "k-b"
                      ? {
                          ...m,
                          profileId: null,
                          identity: { ...m.identity, address: "nowhere.example", remarks: "Gone" },
                        }
                      : m,
                  ),
                }
              : g,
          ),
          schemaVersion: 0,
        } as AppState_Serialize,
      });
      await expect(mockBridge.start(pa.meta.id)).rejects.toThrow();
      const settled = await mockBridge.status();
      expect(settled.state).toBe("stopped");
      expect(settled.runningTarget).toBeNull();
      expect(settled.proxyGroups).toEqual([]);
    } finally {
      await mockBridge.stop();
      await mutateState({
        kind: "replaceState",
        state: { ...before, schemaVersion: 0 } as AppState_Serialize,
      });
    }
  });

  it("publishes a structural Manual selection change as desire beside the launched effective member", async () => {
    const before = (await mockBridge.readState()).state;
    try {
      const { pa } = await twoGroupSetup(before);
      await mockBridge.start(pa.meta.id);
      const current = (await mockBridge.readState()).state.proxyGroups?.find(
        (g) => g.id === "pg-one",
      );
      if (!current) throw new Error("group missing");
      // A structural edit (rename) carrying the selection change: a
      // selection-only edit would switch live instead of pending restart.
      await mutateState({
        kind: "upsertProxyGroup",
        group: { ...current, name: "Renamed", selectedMemberKey: "k-b" },
      });
      const status = await mockBridge.status();
      expect(status.pendingRestart).toBe(true);
      expect(status.proxyGroups?.find((g) => g.groupId === "pg-one")).toMatchObject({
        mode: "manual",
        desiredMemberKey: "k-b",
        effectiveMemberKey: "k-a",
      });
    } finally {
      await mockBridge.stop();
      await mutateState({
        kind: "replaceState",
        state: { ...before, schemaVersion: 0 } as AppState_Serialize,
      });
    }
  });

  it("keeps a mode-changed sibling's previous desire across another group's switch", async () => {
    const before = (await mockBridge.readState()).state;
    try {
      const { pa } = await twoGroupSetup(before);
      await mockBridge.start(pa.meta.id);
      await mutateState({
        kind: "setProxyGroupMemberSelection",
        groupId: "pg-one",
        memberKey: "k-b",
      });
      const current = (await mockBridge.readState()).state.proxyGroups?.find(
        (g) => g.id === "pg-one",
      );
      if (!current) throw new Error("group missing");
      await mutateState({
        kind: "upsertProxyGroup",
        group: { ...current, mode: "autoLatency" as const, selectedMemberKey: null },
      });
      await mutateState({
        kind: "setProxyGroupMemberSelection",
        groupId: "pg-two",
        memberKey: "k-b",
      });
      const status = await mockBridge.status();
      expect(status.proxyGroups?.find((g) => g.groupId === "pg-one")).toMatchObject({
        mode: "manual",
        desiredMemberKey: "k-b",
        effectiveMemberKey: "k-b",
      });
      expect(status.proxyGroups?.find((g) => g.groupId === "pg-two")).toMatchObject({
        desiredMemberKey: "k-b",
        effectiveMemberKey: "k-b",
      });
    } finally {
      await mockBridge.stop();
      await mutateState({
        kind: "replaceState",
        state: { ...before, schemaVersion: 0 } as AppState_Serialize,
      });
    }
  });

  it("plans a subscription-refresh restart from the replacement profile, not the saved group target", async () => {
    const before = (await mockBridge.readState()).state;
    try {
      const url = "https://example.com/sub";
      const fresh = await mockBridge.fetchSubscription(url);
      const fetched1 = fresh[0];
      if (!fetched1) throw new Error("fetched profile missing");
      const running = {
        ...fetched1,
        meta: { ...fetched1.meta, id: "p-run", subId: "s-test", groupId: "g-main" },
      };
      const seedSub = before.subscriptions[0];
      if (!seedSub) throw new Error("seed subscription missing");
      await mutateState({
        kind: "upsertSub",
        subscription: {
          ...seedSub,
          id: "s-test",
          remarks: "Test",
          url,
          groupId: "g-main",
        },
        original: undefined,
      });
      await mutateState({ kind: "upsertProfile", profile: running });
      await mutateState({
        kind: "setSettings",
        settings: { ...before.settings, routingMode: "rules" },
      });
      // A valid group the running profile's route reaches…
      await mutateState({
        kind: "upsertProxyGroup",
        group: {
          id: "pg-two",
          name: "Two",
          engine: "xray",
          origin: { kind: "user" },
          mode: "manual",
          membership: { kind: "explicit" },
          members: [
            { key: "k-a", profileId: "p-run", identity: identityOf(fetched1), sourceTag: null },
          ],
          selectedMemberKey: "k-a",
          probeUrl: null,
          probeIntervalSecs: null,
        },
      });
      // …and a saved group target that could never launch (unresolved member).
      await mutateState({
        kind: "upsertProxyGroup",
        group: {
          id: "pg-broken",
          name: "Broken",
          engine: "xray",
          origin: { kind: "user" },
          mode: "manual",
          membership: { kind: "explicit" },
          members: [
            {
              key: "k-x",
              profileId: null,
              identity: {
                protocol: "custom" as const,
                address: "nowhere.example",
                port: null,
                remarks: "Gone",
              },
              sourceTag: null,
            },
          ],
          selectedMemberKey: "k-x",
          probeUrl: null,
          probeIntervalSecs: null,
        },
      });
      const defaultRoute = before.routes[0];
      if (!defaultRoute) throw new Error("seed route missing");
      await mutateState({
        kind: "upsertRuleBlock",
        block: {
          id: "b-two2",
          name: "B2",
          sourceSubId: null,
          rules: [
            {
              id: "b-two2-rule",
              remarks: "to two",
              enabled: true,
              outboundTag: "",
              target: { kind: "proxyGroup", id: "pg-two" } as const,
              domain: ["two.example"],
            },
          ],
        },
      });
      await mutateState({
        kind: "upsertRoute",
        route: {
          ...defaultRoute,
          blocks: [{ blockId: "b-two2", enabled: true }],
        },
      });
      await mockBridge.start("p-run");
      await mutateState({
        kind: "setActiveTarget",
        target: { kind: "proxyGroup", id: "pg-broken" },
      });

      await mockBridge.applySubscription("s-test");

      const status = await mockBridge.status();
      expect(status.state).toBe("connected");
      expect(status.runningTarget?.kind).toBe("profile");
      expect(status.proxyGroups?.map((g) => g.groupId)).toEqual(["pg-two"]);
      // The persisted selection was never rewritten by the restart.
      const saved = (await mockBridge.readState()).state;
      expect(saved.activeTarget).toEqual({ kind: "proxyGroup", id: "pg-broken" });
    } finally {
      await mockBridge.stop();
      await mutateState({
        kind: "replaceState",
        state: { ...before, schemaVersion: 0 } as AppState_Serialize,
      });
    }
  });
});

describe("mockBridge conditional writes", () => {
  const moveGitBeforeCorp = () =>
    ({
      kind: "moveRoutingRule",
      blockId: "b-work",
      id: "r-git",
      placement: { kind: "before", id: "r-corp" },
    }) as const;

  it("rejects a stale revision without applying the intent", async () => {
    const { state, revision } = await mockBridge.readState();
    const rules = state.ruleBlocks.find((b) => b.id === "b-work")?.rules.map((r) => r.id);
    await expect(
      mockBridge.mutateAtRevision(revision - 1, moveGitBeforeCorp()),
    ).rejects.toMatchObject({ code: "revisionConflict" });
    const after = await mockBridge.readState();
    expect(after.revision).toBe(revision);
    expect(after.state.ruleBlocks.find((b) => b.id === "b-work")?.rules.map((r) => r.id)).toEqual(
      rules,
    );
  });

  it("applies at the current revision", async () => {
    // Normalize the pair first, so the conditional move has a known starting order.
    await mockBridge.mutate({
      kind: "moveRoutingRule",
      blockId: "b-work",
      id: "r-git",
      placement: { kind: "after", id: "r-corp" },
    });
    const { revision } = await mockBridge.readState();
    const applied = await mockBridge.mutateAtRevision(revision, moveGitBeforeCorp());
    expect(applied.revision).toBe(revision + 1);
    expect(applied.state.ruleBlocks.find((b) => b.id === "b-work")?.rules.map((r) => r.id)).toEqual(
      ["r-git", "r-corp"],
    );
  });
});

describe("mockBridge diagnostic scope", () => {
  it("refuses a caller that resolved at another revision", async () => {
    const { revision } = await mockBridge.readState();
    await expect(mockBridge.diagnosticScope("pg1", revision - 1)).rejects.toMatchObject({
      code: "revisionConflict",
    });
  });

  it("excludes withdrawn, preserved and engine-excluded members", () => {
    const member = (
      key: string,
      profileId: string,
      patch: Partial<ProxyGroupMember_Serialize> = {},
    ): ProxyGroupMember_Serialize => ({
      key,
      profileId,
      identity: { protocol: "trojan", address: "ex.com", port: 443, remarks: key },
      sourceTag: null,
      withdrawn: false,
      preserved: false,
      ...patch,
    });
    const plan = diagnosticScopePlan({
      members: [
        member("k-live", "p-live"),
        member("k-preserved", "p-preserved", { preserved: true }),
        member("k-withdrawn", "p-withdrawn", { withdrawn: true }),
        member("k-excluded", "p-excluded"),
        member("k-unresolved", "p-unresolved", { profileId: null }),
      ],
      excluded: [{ profileId: "p-excluded" }],
    });
    expect(plan.memberProfileIds).toEqual(["p-live"]);
    expect(plan.unavailableMembers).toBe(4);
    // The per-probe scope check admits exactly these ids.
    const admitted = (id: string) => plan.memberProfileIds.includes(id);
    expect(admitted("p-live")).toBe(true);
    expect(admitted("p-preserved")).toBe(false);
    expect(admitted("p-excluded")).toBe(false);
  });
});

describe("mockBridge batch scope parity", () => {
  const groupWith = (id: string, profileId: string): ProxyGroup_Serialize => ({
    id,
    name: id,
    engine: "xray",
    origin: { kind: "user" },
    mode: "manual",
    membership: { kind: "explicit" },
    members: [
      {
        key: "k1",
        profileId,
        identity: { protocol: "trojan", address: "ex.com", port: 443, remarks: "Home" },
        sourceTag: null,
        withdrawn: false,
      },
    ],
    selectedMemberKey: "k1",
    probeUrl: null,
    probeIntervalSecs: null,
  });

  it("enforces revision and membership in batch probes, not only in diagnosticScope", async () => {
    const { state } = await mockBridge.readState();
    const [member, other] = state.profiles;
    await mockBridge.mutate({
      kind: "upsertProxyGroup",
      group: groupWith("pg-scope", member.meta.id),
    });
    const current = (await mockBridge.readState()).revision;

    await expect(
      mockBridge.pingAll([member.meta.id], undefined, {
        groupId: "pg-scope",
        expectedRevision: current - 1,
      }),
    ).rejects.toMatchObject({ code: "revisionConflict" });

    // The profile exists but is not a member of this group.
    await expect(
      mockBridge.realPingAll([other.meta.id], undefined, {
        groupId: "pg-scope",
        expectedRevision: current,
      }),
    ).rejects.toMatchObject({ code: "revisionConflict" });
  });

  it("a mid-batch same-id edit conflicts the in-flight probe without a result", async () => {
    const { state } = await mockBridge.readState();
    const member = state.profiles[0];
    await mockBridge.mutate({
      kind: "upsertProxyGroup",
      group: groupWith("pg-mid", member.meta.id),
    });
    const current = (await mockBridge.readState()).revision;
    const scope = { groupId: "pg-mid", expectedRevision: current };
    const streamed: number[] = [];

    const run = mockBridge.pingAll([member.meta.id], (_id, value) => streamed.push(value), scope);
    // Let the pre-probe check pass; the simulated probe is still in flight.
    await new Promise((r) => setTimeout(r, 100));
    const edited = {
      ...member,
      meta: { ...member.meta, remarks: `${member.meta.remarks} edited` },
    } as Profile;
    await mockBridge.mutate({ kind: "upsertProfile", profile: edited });

    // The result was measured against the old configuration: refused, and the
    // callback never receives it.
    await expect(run).rejects.toMatchObject({ code: "revisionConflict" });
    expect(streamed).toEqual([]);
  });

  it("calls onAdmitted after the entry check and before probes for all three", async () => {
    const { state } = await mockBridge.readState();
    const member = state.profiles[0];
    await mockBridge.mutate({
      kind: "upsertProxyGroup",
      group: groupWith("pg-admit", member.meta.id),
    });
    const current = (await mockBridge.readState()).revision;
    const scope = { groupId: "pg-admit", expectedRevision: current };
    const order: string[] = [];

    await mockBridge.pingAll(
      [member.meta.id],
      (id) => order.push(`ping:${id}`),
      scope,
      () => order.push("admitted-ping"),
    );
    expect(order[0]).toBe("admitted-ping");
    expect(order).toContain(`ping:${member.meta.id}`);

    order.length = 0;
    await mockBridge.realPingAll(
      [member.meta.id],
      (id) => order.push(`real:${id}`),
      scope,
      () => order.push("admitted-real"),
    );
    expect(order[0]).toBe("admitted-real");
    expect(order).toContain(`real:${member.meta.id}`);

    const speed = vi.spyOn(mockBridge, "speedTest").mockResolvedValue(123);
    order.length = 0;
    await mockBridge.speedTestAll(
      [member.meta.id],
      (id) => order.push(`speed:${id}`),
      scope,
      () => order.push("admitted-speed"),
    );
    expect(order[0]).toBe("admitted-speed");
    expect(order).toContain(`speed:${member.meta.id}`);
    speed.mockRestore();
  });

  it("does not call onAdmitted when the entry check rejects", async () => {
    const { state, revision } = await mockBridge.readState();
    const member = state.profiles[0];
    const stale = { groupId: "pg-admit", expectedRevision: revision - 1 };
    const admitted = vi.fn();

    await expect(
      mockBridge.pingAll([member.meta.id], undefined, stale, admitted),
    ).rejects.toMatchObject({ code: "revisionConflict" });
    await expect(
      mockBridge.realPingAll([member.meta.id], undefined, stale, admitted),
    ).rejects.toMatchObject({ code: "revisionConflict" });
    await expect(
      mockBridge.speedTestAll([member.meta.id], undefined, stale, admitted),
    ).rejects.toMatchObject({ code: "revisionConflict" });
    expect(admitted).not.toHaveBeenCalled();
  });
});
