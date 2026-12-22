import { describe, expect, it } from "vitest";
import type { ProxyGroup, ProxyGroupRuntimeStatus, Route, RuleBlock } from "../../../lib/bridge";
import { draftResolutionKey, resolutionFingerprint } from "../hooks";
import {
  activeEngine,
  desiredMemberKey,
  displayMembers,
  groupDraftSaveBlocker,
  groupEngineMismatch,
  isPreservedSelection,
  membersForSave,
  membershipSourceLabel,
  membershipSources,
  memberUnavailableReason,
  memberUnavailableReasons,
  proxyGroupIdFromTag,
  proxyGroupReferences,
  runtimeMismatch,
  selectDraftMember,
  unavailableReasonText,
} from "../labels";

const member = (key: string, profileId: string | null, withdrawn = false, preserved = false) => ({
  key,
  profileId,
  identity: { protocol: "trojan" as const, address: "a.example", port: 443, remarks: key },
  sourceTag: null,
  ...(withdrawn ? { withdrawn: true } : {}),
  ...(preserved ? { preserved: true } : {}),
});

const group = (patch: Partial<ProxyGroup> = {}): ProxyGroup =>
  ({
    id: "pg1",
    name: "Group",
    engine: "xray",
    origin: { kind: "user" },
    mode: "manual",
    membership: { kind: "explicit" },
    members: [member("k-a", "p-a"), member("k-b", "p-b")],
    selectedMemberKey: null,
    probeUrl: null,
    probeIntervalSecs: null,
    ...patch,
  }) as ProxyGroup;

describe("proxyGroupReferences", () => {
  const routes = [
    { id: "r1", name: "Default", finalTarget: { kind: "proxyGroup", id: "pg1" } },
    { id: "r2", name: "Work", finalTarget: { kind: "direct" } },
  ] as unknown as Route[];
  const blocks = [
    {
      id: "b1",
      name: "Block",
      sourceSubId: null,
      rules: [
        {
          id: "rule1",
          remarks: "Stream",
          enabled: true,
          outboundTag: "",
          target: { kind: "proxyGroup", id: "pg1" },
        },
        {
          id: "rule2",
          remarks: "Other",
          enabled: true,
          outboundTag: "p-a",
          target: { kind: "profile", id: "p-a" },
        },
      ],
    },
  ] as unknown as RuleBlock[];

  it("names the active target, route finals and rules that point at the group", () => {
    expect(proxyGroupReferences("pg1", { kind: "proxyGroup", id: "pg1" }, routes, blocks)).toEqual({
      isActiveTarget: true,
      routeFinalNames: ["Default"],
      ruleRefs: [{ blockName: "Block", ruleRemarks: "Stream" }],
    });
    expect(
      proxyGroupReferences("pg1", { kind: "profile", id: "p-a" }, routes, blocks).isActiveTarget,
    ).toBe(false);
    expect(
      proxyGroupReferences("pg-other", { kind: "proxyGroup", id: "pg1" }, routes, blocks),
    ).toEqual({
      isActiveTarget: false,
      routeFinalNames: [],
      ruleRefs: [],
    });
  });
});

describe("desiredMemberKey", () => {
  it("is the persisted selection, else the first resolved member", () => {
    const members = group().members;
    expect(desiredMemberKey(group({ selectedMemberKey: "k-b" }), members)).toBe("k-b");
    expect(desiredMemberKey(group(), members)).toBe("k-a");
    expect(desiredMemberKey(group(), [])).toBeNull();
  });

  it("is always null for Auto groups (no persisted desire)", () => {
    expect(desiredMemberKey(group({ mode: "autoLatency" }), group().members)).toBeNull();
  });
});

describe("runtimeMismatch", () => {
  const runtime = (patch: Partial<ProxyGroupRuntimeStatus>): ProxyGroupRuntimeStatus => ({
    groupId: "pg1",
    mode: "manual",
    desiredMemberKey: "k-b",
    effectiveMemberKey: "k-a",
    effectiveKnown: true,
    error: null,
    members: [],
    healthError: null,
    stale: false,
    ...patch,
  });

  it("flags desired != effective and errored switches, never Auto groups", () => {
    expect(runtimeMismatch(runtime({}))).toBe(true);
    expect(runtimeMismatch(runtime({ effectiveMemberKey: "k-b" }))).toBe(false);
    expect(runtimeMismatch(runtime({ effectiveMemberKey: "k-b", error: "boom" }))).toBe(true);
    expect(runtimeMismatch(runtime({ mode: "autoLatency" }))).toBe(false);
  });
});

describe("memberUnavailableReason", () => {
  it("distinguishes withdrawn, unavailable and resolved members", () => {
    expect(memberUnavailableReason(member("k", "p-a", true))).toBe("withdrawn");
    expect(memberUnavailableReason(member("k", null))).toBe("unavailable");
    expect(memberUnavailableReason(member("k", "p-a", false, true))).toBe("unavailable");
    expect(memberUnavailableReason(member("k", "p-a"))).toBeNull();
  });
});

describe("groupEngineMismatch and tag decoding", () => {
  it("only mismatches against a known engine", () => {
    expect(groupEngineMismatch(group(), "sing-box")).toBe(true);
    expect(groupEngineMismatch(group(), "xray")).toBe(false);
    expect(groupEngineMismatch(group(), null)).toBe(false);
  });

  it("decodes the reserved legacy group tag for display", () => {
    expect(proxyGroupIdFromTag("group:pg1")).toBe("pg1");
    expect(proxyGroupIdFromTag(" group:pg1 ")).toBe("pg1");
    expect(proxyGroupIdFromTag("p-a")).toBeNull();
    expect(proxyGroupIdFromTag("group:")).toBeNull();
    expect(proxyGroupIdFromTag("proxy")).toBeNull();
  });
});

describe("groupDraftSaveBlocker", () => {
  const base = {
    name: "Group",
    filterValid: true,
    resolving: false,
    resolveFailed: false,
    hasCurrentResolution: true,
    selectionStale: false,
  };

  it("blocks saves until the current resolution lands, explicit lists too", () => {
    expect(groupDraftSaveBlocker({ ...base, resolving: true })).toBe("resolution");
    expect(groupDraftSaveBlocker({ ...base, resolveFailed: true })).toBe("resolution");
    expect(groupDraftSaveBlocker({ ...base, hasCurrentResolution: false })).toBe("resolution");
    expect(groupDraftSaveBlocker(base)).toBeNull();
  });

  it("blocks a stale Manual selection, but not before a resolution exists", () => {
    expect(groupDraftSaveBlocker({ ...base, selectionStale: true })).toBe("selection");
    expect(groupDraftSaveBlocker({ ...base, resolving: true, selectionStale: true })).toBe(
      "resolution",
    );
  });

  it("keeps name and filter gates first", () => {
    expect(groupDraftSaveBlocker({ ...base, name: "  " })).toBe("name");
    expect(groupDraftSaveBlocker({ ...base, filterValid: false })).toBe("filter");
    expect(groupDraftSaveBlocker(base)).toBeNull();
  });
});

describe("activeEngine", () => {
  const groups = [group(), group({ id: "pg2", engine: "sing-box" })];

  it("uses the active group's engine when a proxy group is the target", () => {
    expect(
      activeEngine({
        activeId: null,
        activeTarget: { kind: "proxyGroup", id: "pg2" },
        proxyGroups: groups,
        resolutions: {},
        serviceEngine: "xray",
      }),
    ).toBe("sing-box");
  });

  it("falls back to the active profile's resolved core, then the running engine", () => {
    expect(
      activeEngine({
        activeId: "p1",
        activeTarget: { kind: "profile", id: "p1" },
        proxyGroups: groups,
        resolutions: { p1: { resolved: "xray" } },
        serviceEngine: "sing-box",
      }),
    ).toBe("xray");
    expect(
      activeEngine({
        activeId: null,
        activeTarget: null,
        proxyGroups: groups,
        resolutions: {},
        serviceEngine: "sing-box",
      }),
    ).toBe("sing-box");
    expect(
      activeEngine({
        activeId: null,
        activeTarget: { kind: "proxyGroup", id: "gone" },
        proxyGroups: groups,
        resolutions: {},
      }),
    ).toBeNull();
  });
});

describe("resolutionFingerprint", () => {
  it("is keyed by the committed revision plus the caller's draft key only", () => {
    expect(resolutionFingerprint(7, "pg1")).toBe("7:pg1:");
    expect(resolutionFingerprint(7, "pg1", "draft-a")).toBe("7:pg1:draft-a");
  });

  it("changes on any committed revision, including a same-endpoint credential or subscription-group change", () => {
    // A subscription refresh that re-creates profile ids, rotates credentials, or
    // moves the subscription to another folder all land as a new committed
    // revision; the fingerprint must not survive any of them.
    expect(resolutionFingerprint(8, "pg1", "draft-a")).not.toBe(
      resolutionFingerprint(7, "pg1", "draft-a"),
    );
  });

  it("changes when the draft changes at the same revision", () => {
    expect(resolutionFingerprint(7, "pg1", "draft-b")).not.toBe(
      resolutionFingerprint(7, "pg1", "draft-a"),
    );
  });

  it("changes when the draft engine changes, so no stale availability survives it", () => {
    // The draft key carries the engine: switching the group engine re-keys
    // the fingerprint and the hook discards the previous resolution (and
    // its unavailable projection) instead of filtering by it.
    const base = group();
    expect(draftResolutionKey({ ...base, engine: "sing-box" })).not.toBe(draftResolutionKey(base));
    expect(draftResolutionKey({ ...base, mode: "autoLatency" })).not.toBe(draftResolutionKey(base));
  });
});

describe("memberUnavailableReasons", () => {
  it("maps the resolver's unavailable projection by profile id", () => {
    const reasons = memberUnavailableReasons([
      { profileId: "c1", reason: 'custom profile "c1" can\'t be a proxy group member' },
      { profileId: "h", reason: 'profile "h" runs only on SingBox, not on Xray' },
    ]);
    expect(reasons.get("c1")).toContain("custom profile");
    expect(reasons.get("h")).toContain("runs only on");
    // A profile the resolver did not name — a compatible custom included —
    // is available as far as the picker is concerned.
    expect(reasons.has("cu-compatible")).toBe(false);
    expect(memberUnavailableReasons([]).size).toBe(0);
  });

  it("does not affect which already-authored members are shown", () => {
    // The picker filter gates only NEW picks: members already in the list
    // (even ones the resolver now deems unavailable) stay listed for
    // removal/diagnosis, resolution entries included.
    const resolved = [member("k-a", "p-a"), member("k-b", "p-b")];
    expect(displayMembers(resolved, []).map((m) => m.key)).toEqual(["k-a", "k-b"]);
    expect(
      memberUnavailableReasons([{ profileId: "p-b", reason: "runs only on SingBox" }]).has("p-b"),
    ).toBe(true);
  });
});

describe("isPreservedSelection", () => {
  const stored = group({ selectedMemberKey: "k-b" });

  it("is true only for the untouched stored selection on an otherwise unchanged group", () => {
    expect(isPreservedSelection(stored, { ...stored, name: "Renamed" })).toBe(true);
    expect(isPreservedSelection(stored, { ...stored, selectedMemberKey: "k-a" })).toBe(false);
    expect(
      isPreservedSelection(stored, {
        ...stored,
        membership: { kind: "dynamic", folderIds: ["g-main"], subIds: [], filter: null },
      }),
    ).toBe(false);
    expect(isPreservedSelection(undefined, stored)).toBe(false);
    expect(isPreservedSelection(stored, group({ mode: "autoLatency" }))).toBe(false);
  });
});

describe("membersForSave", () => {
  const resolved = [member("k-a", "p-new")];
  const stored = [member("k-u", null), member("k-b", "p-b")];

  it("persists the domain resolution, or the draft before one exists", () => {
    expect(membersForSave(resolved, stored)).toEqual(resolved);
    expect(membersForSave([], stored)).toEqual([]);
    expect(membersForSave(null, stored)).toEqual(stored);
  });
});

describe("selectDraftMember", () => {
  it("adds a preview-only member together with its key", () => {
    const preview = member("k-preview", "p-preview");
    const patch = selectDraftMember([], preview);
    expect(patch.selectedMemberKey).toBe("k-preview");
    expect(patch.members).toEqual([preview]);
  });

  it("keeps an existing member once and still selects it", () => {
    const existing = member("k-a", "p-a");
    const patch = selectDraftMember([existing], member("k-a", "p-a"));
    expect(patch.selectedMemberKey).toBe("k-a");
    expect(patch.members).toHaveLength(1);
  });
});

describe("displayMembers", () => {
  const resolved = [member("k-a", "p-a")];
  const stored = [member("k-u", null)];

  it("shows the domain resolution, or the stored list before one exists", () => {
    expect(displayMembers(resolved, stored)).toEqual(resolved);
    expect(displayMembers([], stored)).toEqual([]);
    expect(displayMembers(null, stored)).toEqual(stored);
  });
});

describe("membership sources", () => {
  const dynamic = (
    folderIds: string[],
    subIds: string[],
    filter: string | null = null,
  ): ProxyGroup["membership"] => ({ kind: "dynamic", folderIds, subIds, filter });

  it("reads each dynamic variant, explicit included", () => {
    expect(membershipSources({ kind: "folder", folderIds: ["g-main"], filter: "NL" })).toEqual({
      folderIds: ["g-main"],
      subIds: [],
      filter: "NL",
    });
    expect(membershipSources({ kind: "subscription", subIds: ["s1"] })).toEqual({
      folderIds: [],
      subIds: ["s1"],
      filter: null,
    });
    expect(membershipSources({ kind: "explicit" })).toEqual({
      folderIds: [],
      subIds: [],
      filter: null,
    });
  });

  it("keeps folders and subscriptions together, deduped, ignoring a blank filter", () => {
    expect(membershipSources(dynamic(["g1", "g1", ""], ["s1", "s1"], "   "))).toEqual({
      folderIds: ["g1"],
      subIds: ["s1"],
      filter: null,
    });
  });

  it("summarizes sources for the group list with counted labels", () => {
    const t = (key: string, args?: Record<string, string | number>) =>
      args ? `${key}:${args.count ?? ""}` : key;
    expect(membershipSourceLabel({ kind: "explicit" }, t)).toBeNull();
    expect(membershipSourceLabel({ kind: "folder", folderIds: ["g1"] }, t)).toBe(
      "proxyGroups.membership.folderCount:1",
    );
    expect(membershipSourceLabel(dynamic(["g1", "g2"], ["s1"]), t)).toBe(
      "proxyGroups.membership.folderCount:2 · proxyGroups.membership.subscriptionCount:1",
    );
    // A dynamic row with no source never claims the explicit label.
    expect(membershipSourceLabel(dynamic([], []), t)).toBe("proxyGroups.editor.noSource");
    // Ids whose folder is gone still count (the backend reports the reference).
    expect(membershipSourceLabel(dynamic(["g-gone"], []), t)).toBe(
      "proxyGroups.membership.folderCount:1",
    );
  });
});

it("localizes structured unavailable reasons instead of resolver English", () => {
  const t = (key: string, args?: Record<string, string | number>) =>
    args ? `${key}:${Object.values(args).join("|")}` : key;
  const name = (id: string) => (id === "p1" ? "Alpha" : id);
  expect(
    unavailableReasonText(
      {
        profileId: "p1",
        reason: 'profile "p1" runs only on Xray, not on SingBox',
        structured: { kind: "wrongEngine", profile_id: "p1", locked: "xray", engine: "sing-box" },
      },
      t,
      name,
    ),
  ).toBe("profilePicker.unavailable.wrongEngine:Alpha|xray|sing-box");
  expect(
    unavailableReasonText(
      {
        profileId: "p2",
        reason: "english fallback",
        structured: { kind: "custom", profile_id: "p2" },
      },
      t,
      name,
    ),
  ).toBe("profilePicker.unavailable.custom");
  expect(unavailableReasonText({ profileId: "p3", reason: "legacy english" }, t, name)).toBe(
    "legacy english",
  );
});
