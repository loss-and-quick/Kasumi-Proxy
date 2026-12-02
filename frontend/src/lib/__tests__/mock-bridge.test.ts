import { describe, expect, it } from "vitest";
import { ZodError } from "zod";
import type { AppState_Serialize, Profile } from "../../generated/bindings";
import { AppStateSchema } from "../../generated/schemas";
import { mockBridge } from "../mock-bridge";

const flat = { protocol: "trojan", id: "t1", remarks: "Home", address: "ex.com", port: 443 };

/** The mock's state as a backup, with `profiles` in their place. */
async function backupWith(profiles: unknown[]): Promise<AppState_Serialize> {
  return { ...(await mockBridge.readState()), profiles: profiles as Profile[], schemaVersion: 0 };
}

describe("mockBridge", () => {
  it("reads back a backup exported from it", async () => {
    const text = await (await mockBridge.exportBackup()).text();
    const parsed = AppStateSchema.safeParse(JSON.parse(text));
    expect(parsed.success).toBe(true);
    const backup = await backupWith((await mockBridge.readState()).profiles);
    const restored = await mockBridge.importBackup(backup, "merge");
    expect(restored.skippedProfiles).toBe(0);
  });

  it("leaves out and counts a profile it would have to migrate", async () => {
    const before = await mockBridge.readState();
    const restored = await mockBridge.importBackup(await backupWith([flat]), "merge");
    expect(restored.skippedProfiles).toBe(1);
    expect(restored.state.profiles).toEqual(before.profiles);
  });

  it("refuses an import intent it would have to migrate", async () => {
    const before = await mockBridge.readState();
    const incoming = await backupWith([flat]);
    await expect(
      mockBridge.mutate({ kind: "importBackup", incoming, mode: "merge" }),
    ).rejects.toBeInstanceOf(ZodError);
    expect((await mockBridge.readState()).profiles).toEqual(before.profiles);
  });

  it("exports unpinned profile and refuses pinned tuic or spki profile", async () => {
    const unpinnedTuic = {
      protocol: "tuic",
      meta: { id: "t1", remarks: "TuicNode" },
      endpoint: { address: "1.2.3.4", port: 443 },
    } as Profile;
    expect(await mockBridge.buildShareLink(unpinnedTuic)).toContain("tuic://");

    const pinnedTuic = {
      protocol: "tuic",
      meta: { id: "t2", remarks: "PinnedTuic" },
      endpoint: { address: "1.2.3.4", port: 443 },
      tls: { pcs: "abcdef" },
    } as unknown as Profile;
    await expect(mockBridge.buildShareLink(pinnedTuic)).rejects.toThrow(
      "tuic share links do not support TLS pinning",
    );

    const spkiVless = {
      protocol: "vless",
      meta: { id: "v1", remarks: "SpkiVless" },
      endpoint: { address: "1.2.3.4", port: 443 },
      tls: { security: "tls", pcs: "abcdef", pcsKind: "spki" },
    } as unknown as Profile;
    await expect(mockBridge.buildShareLink(spkiVless)).rejects.toThrow(
      "vless share links do not support public key (SPKI) pinning",
    );
  });

  it("uses the same effective pin and validation as share export", async () => {
    const validPin = "0123456789abcdef".repeat(4);
    const malformedVless = {
      protocol: "vless",
      meta: { id: "v2", remarks: "Malformed" },
      endpoint: { address: "1.2.3.4", port: 443 },
      tls: { security: "tls", pcs: "bad", pcsKind: "cert" },
    } as unknown as Profile;
    await expect(mockBridge.buildShareLink(malformedVless)).rejects.toThrow(
      "vless share link has an unreadable TLS pin",
    );

    const noncanonicalVless = {
      ...malformedVless,
      tls: { security: "tls", pcs: `${"A".repeat(42)}B=`, pcsKind: "cert" },
    } as unknown as Profile;
    await expect(mockBridge.buildShareLink(noncanonicalVless)).rejects.toThrow(
      "vless share link has an unreadable TLS pin",
    );

    const prefixedBase64 = {
      ...malformedVless,
      tls: { security: "tls", pcs: `sha256- ${"A".repeat(43)}=`, pcsKind: "cert" },
    } as unknown as Profile;
    await expect(mockBridge.buildShareLink(prefixedBase64)).resolves.toContain("vless://");

    const dormantLeaf = {
      ...malformedVless,
      meta: { id: "v3", remarks: "Dormant" },
      tls: { security: "none", pcs: validPin, pcsKind: "leafcert" },
    } as unknown as Profile;
    await expect(mockBridge.buildShareLink(dormantLeaf)).resolves.toContain("vless://");

    const hysteria = {
      protocol: "hysteria2",
      meta: { id: "h1", remarks: "Hysteria" },
      endpoint: { address: "1.2.3.4", port: 443 },
      pinSha256: validPin,
      tls: { security: "none", pcs: validPin, pcsKind: "leafcert" },
    } as unknown as Profile;
    await expect(mockBridge.buildShareLink(hysteria)).resolves.toContain("hysteria2://");

    const shadowtls = {
      protocol: "shadowtls",
      meta: { id: "s1", remarks: "ShadowTLS" },
      endpoint: { address: "1.2.3.4", port: 443 },
      tls: { security: "none", pcs: validPin, pcsKind: "cert" },
    } as unknown as Profile;
    await expect(mockBridge.buildShareLink(shadowtls)).rejects.toThrow(
      "shadowtls share links do not support TLS pinning",
    );
  });

  it("resolves route assignments and subscription ownership from mock state", async () => {
    const before = await mockBridge.readState();
    try {
      const next = await mockBridge.mutate({
        kind: "ensureGroup",
        id: "g-prov",
        name: "  Provider  ",
        subId: "s-test",
      });
      expect(next.groups.some((g) => g.id === "g-prov" && g.name === "Provider")).toBe(true);

      const reused = await mockBridge.mutate({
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
      await mockBridge.mutate({
        kind: "replaceState",
        state: { ...before, schemaVersion: 0 } as AppState_Serialize,
      });
    }
  });

  it("handles __proto__ profile IDs, Rust whitespace trimming, empty sourceSubId, immutable legacy routes, and duplicate profile IDs", async () => {
    const { applyMutation, normalizeRoutes, resolveRouteAssignments } = await import(
      "../apply-mutation"
    );
    const before = await mockBridge.readState();
    try {
      const protoProfile = {
        protocol: "vless",
        meta: { id: "__proto__", remarks: "Proto", groupId: "g-main" },
        endpoint: { address: "1.2.3.4", port: 443 },
        uuid: "u1",
      } as unknown as Profile;
      const assignments = resolveRouteAssignments({
        profiles: [protoProfile],
        routes: before.routes,
      });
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
      const normalized = normalizeRoutes({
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

      let state = applyMutation(before, {
        kind: "ensureGroup",
        id: "g-prov",
        name: "Provider",
        subId: null,
      });
      state = applyMutation(state, {
        kind: "ensureGroup",
        id: "g-bom",
        name: "\uFEFFProvider",
        subId: null,
      });
      expect(state.groups.some((g) => g.id === "g-bom")).toBe(true);
      const unchanged = applyMutation(state, {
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
      const imported = applyMutation(withEmptyOwner, {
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

      const p1 = {
        protocol: "vless",
        meta: { id: "dup-1", remarks: "One", groupId: "g-main" },
        endpoint: { address: "1.2.3.4", port: 443 },
        uuid: "u1",
      } as unknown as Profile;
      const withP1 = applyMutation(before, { kind: "addProfiles", profiles: [p1] });
      expect(() =>
        applyMutation(withP1, {
          kind: "addProfiles",
          profiles: [{ ...p1, meta: { ...p1.meta, groupId: "g-other" } }],
        }),
      ).toThrow("duplicate profile id: dup-1");
      expect(() =>
        applyMutation(before, {
          kind: "replaceState",
          state: { ...before, profiles: [p1, p1], schemaVersion: 0 } as AppState_Serialize,
        }),
      ).toThrow("duplicate profile id: dup-1");
      expect(() =>
        applyMutation(withP1, {
          kind: "cloneProfile",
          id: "dup-1",
          newId: "dup-1",
          remarks: "Copy",
        }),
      ).toThrow("duplicate profile id: dup-1");
      expect(() =>
        applyMutation(before, {
          kind: "importBackup",
          mode: "merge",
          incoming: { ...before, profiles: [p1, p1], schemaVersion: 0 } as AppState_Serialize,
        }),
      ).toThrow("duplicate profile id: dup-1");
      await expect(
        mockBridge.mutate({
          kind: "cloneProfile",
          id: before.profiles[0].meta.id,
          newId: before.profiles[0].meta.id,
          remarks: "Copy",
        }),
      ).rejects.toThrow(`duplicate profile id: ${before.profiles[0].meta.id}`);

      // Duplicate profile IDs keep the first route assignment (matching Rust route_for).
      const dupFirst = {
        protocol: "vless",
        meta: { id: "dup-route", remarks: "First", groupId: "g-main" },
        endpoint: { address: "1.2.3.4", port: 443 },
        uuid: "u1",
      } as unknown as Profile;
      const dupSecond = {
        protocol: "vless",
        meta: { id: "dup-route", remarks: "Second", groupId: "g-team" },
        endpoint: { address: "1.2.3.5", port: 443 },
        uuid: "u2",
      } as unknown as Profile;
      const dupAssignments = resolveRouteAssignments({
        profiles: [dupFirst, dupSecond],
        routes: [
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
      });
      expect(dupAssignments["dup-route"]).toEqual({
        routeId: "route-default",
        reason: "default",
      });

      // Duplicate profile IDs keep the first absent route when the first entry has no route.
      const absentAssignments = resolveRouteAssignments({
        profiles: [dupFirst, dupSecond],
        routes: [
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
      });
      expect(absentAssignments["dup-route"]).toBeUndefined();

      // Unnormalized state with a profile listed on a disabled default route reports "default"
      // fallback, while an enabled default route pin reports "profile".
      const disabledDefaultAssignments = resolveRouteAssignments({
        profiles: [dupFirst],
        routes: [
          {
            ...before.routes[0],
            enabled: false,
            profiles: ["dup-route"],
          },
        ],
      });
      expect(disabledDefaultAssignments["dup-route"]).toEqual({
        routeId: "route-default",
        reason: "default",
      });
      const enabledDefaultAssignments = resolveRouteAssignments({
        profiles: [dupFirst],
        routes: [
          {
            ...before.routes[0],
            enabled: true,
            profiles: ["dup-route"],
          },
        ],
      });
      expect(enabledDefaultAssignments["dup-route"]).toEqual({
        routeId: "route-default",
        reason: "profile",
      });

      // importBackup allows duplicate entries for already-existing profile IDs (discarded on restore)
      // while still rejecting duplicate IDs among newly added profiles, including in merge mode
      // when the first entry matches an existing profile by identity.
      const newProfile = {
        protocol: "vless",
        meta: { id: "new-unique", remarks: "New", groupId: "g-main" },
        endpoint: { address: "9.9.9.9", port: 443 },
        uuid: "u-new",
      } as unknown as Profile;
      const restored = applyMutation(before, {
        kind: "importBackup",
        mode: "replace",
        incoming: {
          ...before,
          profiles: [before.profiles[0], before.profiles[0], newProfile],
          schemaVersion: 0,
        } as AppState_Serialize,
      });
      expect(restored.profiles.some((p) => p.meta.id === "new-unique")).toBe(true);
      expect(() =>
        applyMutation(before, {
          kind: "importBackup",
          mode: "replace",
          incoming: {
            ...before,
            profiles: [before.profiles[0], newProfile, newProfile],
            schemaVersion: 0,
          } as AppState_Serialize,
        }),
      ).toThrow("duplicate profile id: new-unique");
      const sameIdentityDup = {
        ...before.profiles[0],
        meta: { ...before.profiles[0].meta, id: "dup-after-identity" },
      } as Profile;
      const distinctDup = {
        ...newProfile,
        meta: { ...newProfile.meta, id: "dup-after-identity" },
      } as Profile;
      expect(() =>
        applyMutation(before, {
          kind: "importBackup",
          mode: "merge",
          incoming: {
            ...before,
            profiles: [sameIdentityDup, distinctDup],
            schemaVersion: 0,
          } as AppState_Serialize,
        }),
      ).toThrow("duplicate profile id: dup-after-identity");
    } finally {
      await mockBridge.mutate({
        kind: "replaceState",
        state: { ...before, schemaVersion: 0 } as AppState_Serialize,
      });
    }
  });
});
