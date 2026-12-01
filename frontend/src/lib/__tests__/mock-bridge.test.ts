import { afterEach, describe, expect, it } from "vitest";
import { ZodError } from "zod";
import type {
  AppState_Serialize,
  CoreEngine,
  Profile,
  ProxyGroup_Serialize as ProxyGroup,
  ServiceStatus_Serialize,
  Transport,
} from "../../generated/bindings";
import { AppStateSchema } from "../../generated/schemas";
import { mockBridge } from "../mock-bridge";
import { emptyProfile } from "../profile-utils";
import { DEFAULT_ROUTE_ID, newRoute } from "../routes";

const flat = { protocol: "trojan", id: "t1", remarks: "Home", address: "ex.com", port: 443 };

/** The mock's state as a backup, with `profiles` in their place. */
async function backupWith(profiles: unknown[]): Promise<AppState_Serialize> {
  return { ...(await mockBridge.readState()), profiles: profiles as Profile[], schemaVersion: 0 };
}

/** A vless profile whose transport, chain hop and core preference vary. */
function vless(
  id: string,
  remarks: string,
  extra: {
    transport?: Transport;
    via?: string;
    coreType?: CoreEngine;
    groupId?: string;
  } = {},
): Profile {
  const p = emptyProfile("vless");
  if (p.protocol === "vless") {
    p.meta = {
      ...p.meta,
      id,
      remarks,
      groupId: extra.groupId ?? "g1",
      coreType: extra.coreType ?? null,
      via: extra.via ?? null,
    };
    if (extra.transport) p.transport = extra.transport;
  }
  return p;
}

/** A hysteria2 profile: sing-box only, so it pins the chain it is in. */
function hysteria2(id: string, remarks: string): Profile {
  const p = emptyProfile("hysteria2");
  if (p.protocol === "hysteria2") p.meta = { ...p.meta, id, remarks, groupId: "g1" };
  return p;
}

/** A folder-membership group: the mock's dynamic resolution path. */
function folderGroup(id: string, folderId: string): ProxyGroup {
  return {
    id,
    name: id,
    engine: "xray",
    origin: { kind: "user" },
    mode: "manual",
    membership: { kind: "folder", folderId, filter: null },
    members: [],
    selectedMemberKey: null,
    singboxOptions: null,
  };
}

/** An explicit-membership group with a placeholder member. */
function explicitGroup(id: string): ProxyGroup {
  return {
    id,
    name: id,
    engine: "xray",
    origin: { kind: "user" },
    mode: "manual",
    membership: { kind: "explicit" },
    members: [groupMember("mk-live", "p-live")],
    selectedMemberKey: null,
    singboxOptions: null,
  };
}

function groupMember(key: string, profileId: string): ProxyGroup["members"][number] {
  return {
    key,
    profileId,
    identity: { protocol: "vless", address: "node.example", port: 443, remarks: key },
    sourceTag: null,
  };
}

afterEach(async () => {
  await mockBridge.stop();
});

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

  it("handles proxy group start, runtime mapping, and live selection in mock bridge", async () => {
    const before = { ...(await mockBridge.readState()), schemaVersion: 0 };
    const manualGroup = {
      id: "pg-mock-1",
      name: "Manual Group",
      engine: "xray" as const,
      origin: { kind: "user" as const },
      mode: "manual" as const,
      membership: { kind: "explicit" as const },
      members: [
        {
          key: "m1",
          identity: { protocol: "vless" as const, address: "1.1.1.1", remarks: "M1" },
          profileId: "p-mock-live",
        },
        {
          key: "m2",
          identity: { protocol: "vless" as const, address: "2.2.2.2", remarks: "M2" },
          profileId: "p-mock-live",
        },
      ],
      selectedMemberKey: "m1",
    };

    const autoGroup = {
      id: "pg-mock-2",
      name: "Auto Group",
      engine: "sing-box" as const,
      origin: { kind: "user" as const },
      mode: "autoLatency" as const,
      membership: { kind: "explicit" as const },
      members: [
        {
          key: "a1",
          identity: { protocol: "vless" as const, address: "3.3.3.3", remarks: "A1" },
        },
      ],
    };

    await mockBridge.mutate({
      kind: "replaceState",
      state: { ...before, profiles: [vless("p-mock-live", "Live")] },
    });
    await mockBridge.mutate({ kind: "addProxyGroup", group: manualGroup });
    await mockBridge.mutate({ kind: "addProxyGroup", group: autoGroup });

    const status = await mockBridge.start({ kind: "proxyGroup", id: "pg-mock-1" });
    expect(status.state).toBe("connected");
    expect(status.activeTarget).toEqual({ kind: "proxyGroup", id: "pg-mock-1" });
    expect(status.groups).toHaveLength(2);
    expect(status.groups.find((group) => group.groupId === "pg-mock-2")?.members).toEqual([]);

    const manualRuntime = status.groups.find((g) => g.groupId === "pg-mock-1");
    expect(manualRuntime?.desiredMemberKey).toBe("m1");
    expect(manualRuntime?.effectiveMemberKey).toBe("m1");

    const autoRuntime = status.groups.find((g) => g.groupId === "pg-mock-2");
    expect(autoRuntime?.members).toEqual([]);
    expect(autoRuntime?.effectiveMemberKey).toBeNull();

    // Live member switch
    await mockBridge.selectGroupMember("pg-mock-1", "m2");
    const updated = await mockBridge.status();
    const updatedRuntime = updated.groups.find((g) => g.groupId === "pg-mock-1");
    expect(updatedRuntime?.desiredMemberKey).toBe("m2");
    expect(updatedRuntime?.effectiveMemberKey).toBe("m2");

    await mockBridge.selectGroupMember("pg-mock-1", null);
    const reset = await mockBridge.status();
    const resetRuntime = reset.groups.find((group) => group.groupId === "pg-mock-1");
    expect(resetRuntime?.effectiveMemberKey).toBe("m1");
    expect(resetRuntime?.desiredMemberKey).toBe("m1");

    // Rejection on invalid member or non-manual group
    await expect(mockBridge.selectGroupMember("pg-mock-1", "non-existent")).rejects.toThrow(
      "member non-existent not found",
    );
    await expect(mockBridge.selectGroupMember("pg-mock-2", "a1")).rejects.toThrow(
      "cannot select member on non-manual group",
    );
    await mockBridge.mutate({ kind: "replaceState", state: before });
  });

  it("pushes live status immediately to onStatus subscriber when selecting member", async () => {
    const before = { ...(await mockBridge.readState()), schemaVersion: 0 };
    await mockBridge.mutate({
      kind: "replaceState",
      state: {
        ...before,
        profiles: [vless("p-mock-live", "Live")],
        proxyGroups: [
          {
            ...explicitGroup("pg-mock-1"),
            members: [groupMember("m1", "p-mock-live")],
          },
        ],
      },
    });
    let pushedStatus: ServiceStatus_Serialize | null = null;
    const unsub = mockBridge.onStatus((s) => {
      pushedStatus = s as ServiceStatus_Serialize;
    });

    try {
      await mockBridge.selectGroupMember("pg-mock-1", "m1");
      if (!pushedStatus) throw new Error("expected pushedStatus");
      const status = pushedStatus as ServiceStatus_Serialize;
      expect(status.groups).toEqual([]);
      expect(
        (await mockBridge.readState()).proxyGroups.find((g) => g.id === "pg-mock-1")
          ?.selectedMemberKey,
      ).toBe("m1");
    } finally {
      unsub();
      await mockBridge.mutate({ kind: "replaceState", state: before });
    }
  });

  it("uses the default route when a scoped group route is disabled or absent", async () => {
    const before = { ...(await mockBridge.readState()), schemaVersion: 0 };
    try {
      const disabled = {
        ...newRoute("disabled", "Disabled"),
        enabled: false,
        proxyGroups: ["pg"],
      };
      await mockBridge.mutate({
        kind: "replaceState",
        state: { ...before, routes: [newRoute(DEFAULT_ROUTE_ID, "Default"), disabled] },
      });
      expect(await mockBridge.resolvedRoute({ kind: "proxyGroup", id: "pg" })).toBe(
        DEFAULT_ROUTE_ID,
      );
      expect(await mockBridge.resolvedRoute({ kind: "proxyGroup", id: "other" })).toBe(
        DEFAULT_ROUTE_ID,
      );
    } finally {
      await mockBridge.mutate({ kind: "replaceState", state: before });
    }
  });

  it("resolves dynamic members with exclusions and the configured limit", async () => {
    const before = { ...(await mockBridge.readState()), schemaVersion: 0 };
    const valid = (id: string): Profile => ({
      ...emptyProfile("vless"),
      meta: { id, remarks: id, groupId: "dynamic" },
    });
    const custom: Profile = {
      ...emptyProfile("custom"),
      meta: { id: "custom", remarks: "Custom", groupId: "dynamic" },
    };
    try {
      await mockBridge.mutate({
        kind: "replaceState",
        state: {
          ...before,
          profiles: [valid("one"), valid("two"), valid("three"), custom],
          settings: { ...before.settings, groupMemberLimit: 2 },
        },
      });
      const resolved = await mockBridge.resolveProxyGroupMembers({
        id: "dynamic",
        name: "Dynamic",
        engine: "xray",
        origin: { kind: "user" },
        mode: "manual",
        membership: { kind: "folder", folderId: "dynamic", filter: null },
        members: [],
        selectedMemberKey: null,
        singboxOptions: null,
      });
      expect(resolved.members).toHaveLength(2);
      expect(resolved.excluded).toEqual([{ profileId: "custom", reason: "customMultiOutbound" }]);
      expect(resolved.truncated).toBe(true);
    } finally {
      await mockBridge.mutate({ kind: "replaceState", state: before });
    }
  });

  it("blocks capability-forced members and customs while a core preference stays selectable", async () => {
    const pCustom: Profile = {
      ...emptyProfile("custom"),
      meta: { id: "p-custom", remarks: "Custom", groupId: "g1" },
    };
    // A core preference picks the default engine; it is not a capability, so the
    // member stays valid on the other engine too.
    const pPreferredXray: Profile = {
      ...emptyProfile("vless"),
      meta: { id: "p-preferred-xray", remarks: "Preferred Xray", groupId: "g1", coreType: "xray" },
    };
    const pHysteria: Profile = {
      ...emptyProfile("hysteria2"),
      meta: { id: "p-hy2", remarks: "Hy2", groupId: "g1" },
    };

    const pDual = emptyProfile("vless");
    const resSingBox = await mockBridge.validateProxyGroupMembers("sing-box", [
      pCustom,
      pHysteria,
      pPreferredXray,
      pDual,
    ]);
    expect(resSingBox).toEqual([
      { profileId: "p-custom", compatible: false, reason: "customMultiOutbound" },
      {
        profileId: "p-hy2",
        compatible: true,
        reason: null,
        memberKey: "mock:p-hy2",
        identity: expect.objectContaining({ protocol: "hysteria2", remarks: "Hy2" }),
      },
      expect.objectContaining({
        profileId: "p-preferred-xray",
        compatible: true,
        reason: null,
        memberKey: "mock:p-preferred-xray",
      }),
      expect.objectContaining({ profileId: pDual.meta.id, compatible: true }),
    ]);

    const resXray = await mockBridge.validateProxyGroupMembers("xray", [pHysteria, pPreferredXray]);
    expect(resXray).toEqual([
      { profileId: "p-hy2", compatible: false, reason: "forcedCoreMismatch" },
      expect.objectContaining({ profileId: "p-preferred-xray", compatible: true, reason: null }),
    ]);
  });

  it("resolves cores by chain forcing and keeps a preference a default, not a capability", async () => {
    const pPreferred: Profile = vless("p-pref", "Preferred", { coreType: "sing-box" });
    const hop = hysteria2("hop-hy2", "Hy2 hop");
    const chained = vless("p-chained", "Chained", { via: "hop-hy2" });

    const [resolvedPref, resolvedChained] = await mockBridge.resolveCores([
      pPreferred,
      hop,
      chained,
    ]);
    expect(resolvedPref).toMatchObject({ resolved: "sing-box", forced: null });
    expect(resolvedChained).toMatchObject({ resolved: "sing-box", forced: "sing-box" });
  });

  it("mirrors transport pins and chain conflicts in member compatibility", async () => {
    const hop = hysteria2("hop-hy2", "Hy2 hop");
    const quic = vless("p-quic", "Quic", { transport: { kind: "quic" } });
    const viaHop = vless("p-via", "Via hop", { via: "hop-hy2" });
    const kcpViaHop = vless("p-kcp-via", "Kcp via hop", {
      transport: { kind: "kcp" },
      via: "hop-hy2",
    });

    const [quicResult, viaResult, conflictResult] = await mockBridge.validateProxyGroupMembers(
      "xray",
      [quic, viaHop, kcpViaHop, hop],
    );
    expect(quicResult).toMatchObject({
      profileId: "p-quic",
      compatible: false,
      reason: "forcedCoreMismatch",
    });
    expect(viaResult).toMatchObject({
      profileId: "p-via",
      compatible: false,
      reason: "forcedCoreMismatch",
    });
    expect(conflictResult).toMatchObject({
      profileId: "p-kcp-via",
      compatible: false,
      reason: "coreConflict",
    });
  });

  it("materializes dynamic group members into canonical state on add and update", async () => {
    const before = { ...(await mockBridge.readState()), schemaVersion: 0 };
    try {
      await mockBridge.mutate({
        kind: "replaceState",
        state: {
          ...before,
          profiles: [
            vless("one", "One", { groupId: "dyn" }),
            vless("two", "Two", { groupId: "dyn" }),
          ],
          groups: [...before.groups, { id: "dyn", name: "Dynamic", subId: null }],
          proxyGroups: [],
        },
      });
      await mockBridge.mutate({
        kind: "addProxyGroup",
        group: folderGroup("pg-dyn", "dyn"),
      });
      const added = (await mockBridge.readState()).proxyGroups.find((g) => g.id === "pg-dyn");
      expect(added?.members.map((m) => m.profileId)).toEqual(["one", "two"]);

      // The saved members are canonical, so live selection finds them.
      await expect(
        mockBridge.selectGroupMember("pg-dyn", added?.members[0]?.key ?? ""),
      ).resolves.toEqual({ ok: true });

      await mockBridge.mutate({
        kind: "updateProxyGroup",
        group: {
          ...folderGroup("pg-dyn", "dyn"),
          membership: { kind: "folder", folderId: "dyn", filter: "One" },
        },
      });
      const updated = (await mockBridge.readState()).proxyGroups.find((g) => g.id === "pg-dyn");
      expect(updated?.members.map((m) => m.profileId)).toEqual(["one"]);
    } finally {
      await mockBridge.mutate({ kind: "replaceState", state: before });
    }
  });

  it("resolves route engines without counting profiles pinned to another route", async () => {
    const before = { ...(await mockBridge.readState()), schemaVersion: 0 };
    try {
      const xray = vless("xray", "Xray", { groupId: "folder" });
      const singbox = hysteria2("singbox", "Sing-box");
      await mockBridge.mutate({
        kind: "replaceState",
        state: {
          ...before,
          profiles: [xray, singbox],
          groups: [{ id: "folder", name: "Folder", subId: null }],
          routes: [
            { ...newRoute(DEFAULT_ROUTE_ID, "Default"), profiles: ["singbox"] },
            { ...newRoute("folder-route", "Folder route"), groups: ["folder"] },
          ],
          proxyGroups: [{ ...explicitGroup("group"), engine: "sing-box" }],
        },
      });
      expect(await mockBridge.routeRootEngines(["folder-route"])).toEqual(["xray"]);
      expect(await mockBridge.routeRootEngines()).toEqual(["sing-box"]);
      expect(await mockBridge.proxyGroupLimits()).toEqual({ maxGroups: 64, maxNameLen: 128 });
    } finally {
      await mockBridge.mutate({ kind: "replaceState", state: before });
    }
  });

  it("refreshes dynamic members and detaches deleted explicit profiles", async () => {
    const before = { ...(await mockBridge.readState()), schemaVersion: 0 };
    try {
      await mockBridge.mutate({
        kind: "replaceState",
        state: {
          ...before,
          profiles: [
            vless("one", "One", { groupId: "dyn" }),
            vless("two", "Two", { groupId: "dyn" }),
          ],
          groups: [{ id: "dyn", name: "Dynamic", subId: null }],
          proxyGroups: [folderGroup("dynamic", "dyn")],
        },
      });
      await mockBridge.mutate({ kind: "moveProfiles", ids: ["two"], groupId: "elsewhere" });
      expect((await mockBridge.readState()).proxyGroups[0].members.map((m) => m.profileId)).toEqual(
        ["one"],
      );
      await mockBridge.mutate({
        kind: "addProfiles",
        profiles: [vless("three", "Three", { groupId: "dyn" })],
      });
      expect((await mockBridge.readState()).proxyGroups[0].members.map((m) => m.profileId)).toEqual(
        ["three", "one"],
      );
      await mockBridge.mutate({
        kind: "addProxyGroup",
        group: explicitGroup("explicit"),
      });
      await mockBridge.mutate({
        kind: "replaceState",
        state: {
          ...(await mockBridge.readState()),
          schemaVersion: 0,
          profiles: [vless("p-live", "Live")],
        },
      });
      const removed = (await mockBridge.readState()).proxyGroups.find(
        (group) => group.id === "explicit",
      );
      expect(removed?.members[0]?.profileId).toBeNull();
      await expect(mockBridge.selectGroupMember("explicit", "mk-live")).rejects.toThrow(
        "unavailable",
      );
    } finally {
      await mockBridge.mutate({ kind: "replaceState", state: before });
    }
  });

  it("clones dynamic groups as explicit and removes subscription-owned groups", async () => {
    const before = { ...(await mockBridge.readState()), schemaVersion: 0 };
    try {
      const imported: ProxyGroup = {
        ...folderGroup("imported", "dyn"),
        origin: { kind: "subscription", subId: "sub", sourceTag: "tag" },
      };
      await mockBridge.mutate({
        kind: "replaceState",
        state: {
          ...before,
          profiles: [vless("p", "P", { groupId: "dyn" })],
          groups: [{ id: "dyn", name: "Dynamic", subId: null }],
          subscriptions: [
            {
              id: "sub",
              remarks: "Sub",
              url: "https://example.com/sub",
              enabled: true,
              groupId: "g-main",
              autoUpdate: false,
              interval: 6,
              allowInsecure: false,
              userAgent: "",
              filter: "",
              updateMode: "auto",
              lastUpdated: "",
              count: 1,
              lastError: null,
              prevProfile: null,
              nextProfile: null,
              manualTitle: false,
              intervalOverride: false,
              bodyEncrypted: false,
              insecureByProvider: false,
              allowProviderConfigs: false,
            },
          ],
          proxyGroups: [imported],
        },
      });
      await mockBridge.mutate({
        kind: "cloneProxyGroup",
        id: "imported",
        newId: "clone",
        name: "Clone",
      });
      const cloned = (await mockBridge.readState()).proxyGroups.find(
        (group) => group.id === "clone",
      );
      expect(cloned?.membership).toEqual({ kind: "explicit" });
      expect(cloned?.members.map((member) => member.profileId)).toEqual(["p"]);
      await mockBridge.mutate({ kind: "removeSub", id: "sub", deleteGroup: false });
      expect((await mockBridge.readState()).proxyGroups.map((group) => group.id)).toEqual([
        "clone",
      ]);
    } finally {
      await mockBridge.mutate({ kind: "replaceState", state: before });
    }
  });

  it("ignores stale starts and keeps one uptime timer", async () => {
    const first = mockBridge.start({ kind: "proxyGroup", id: "pg-mock-1" });
    await new Promise((resolve) => setTimeout(resolve, 100));
    const second = mockBridge.start({ kind: "proxyGroup", id: "pg-mock-2" });
    await new Promise((resolve) => setTimeout(resolve, 100));
    const stopped = await mockBridge.stop();
    expect(stopped.state).toBe("stopped");
    expect((await first).state).toBe("stopped");
    expect((await second).state).toBe("stopped");
    expect((await mockBridge.status()).uptimeSec).toBe(0);
    await mockBridge.start({ kind: "proxyGroup", id: "pg-mock-1" });
    await new Promise((resolve) => setTimeout(resolve, 1700));
    const uptime = (await mockBridge.status()).uptimeSec;
    expect(uptime).toBeGreaterThan(0);
    await mockBridge.start({ kind: "proxyGroup", id: "pg-mock-1" });
    await new Promise((resolve) => setTimeout(resolve, 1700));
    const restartedUptime = (await mockBridge.status()).uptimeSec;
    expect(restartedUptime).toBeGreaterThan(0);
    expect(restartedUptime).toBeLessThanOrEqual(uptime);
    await mockBridge.stop();
    await new Promise((resolve) => setTimeout(resolve, 1100));
    expect((await mockBridge.status()).uptimeSec).toBe(0);
  }, 10_000);

  it("reports group readiness issues the backend would", async () => {
    const before = { ...(await mockBridge.readState()), schemaVersion: 0 };
    try {
      await mockBridge.mutate({
        kind: "replaceState",
        state: {
          ...before,
          profiles: [vless("p-live", "Live"), hysteria2("p-hy2", "Hy2")],
          groups: [{ id: "g-live", name: "Live", subId: null }],
          proxyGroups: [
            folderGroup("pg-src", "g-gone"),
            { ...explicitGroup("pg-empty"), members: [] },
            {
              ...explicitGroup("pg-eng"),
              members: [groupMember("mk-hy2", "p-hy2")],
            },
          ],
        },
      });

      const missing = await mockBridge.checkReadiness({ kind: "proxyGroup", id: "pg-none" });
      expect(missing.issues).toEqual([{ kind: "groupNotFound", id: "pg-none" }]);
      expect(missing.ok).toBe(false);

      const empty = await mockBridge.checkReadiness({ kind: "proxyGroup", id: "pg-empty" });
      expect(empty.issues).toContainEqual({ kind: "groupEmpty", id: "pg-empty" });

      const source = await mockBridge.checkReadiness({ kind: "proxyGroup", id: "pg-src" });
      expect(source.issues).toContainEqual({
        kind: "groupSourceNotFound",
        group_id: "pg-src",
        source_kind: "folder",
        source_id: "g-gone",
      });

      const engine = await mockBridge.checkReadiness({ kind: "proxyGroup", id: "pg-eng" });
      expect(engine.issues).toContainEqual({
        kind: "groupEngineMismatch",
        group_id: "pg-eng",
        expected: "xray",
        actual: "sing-box",
      });
      expect(engine.ok).toBe(false);
    } finally {
      await mockBridge.mutate({ kind: "replaceState", state: before });
    }
  });
});
