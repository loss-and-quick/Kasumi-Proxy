import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { ProxyGroup } from "../../../generated/bindings";
import { EMPTY_SETTINGS } from "../../../store/defaults";
import { useAppStore } from "../../../store/useAppStore";
import { ProxyGroupSheet } from "../ProxyGroupSheet";

describe("ProxyGroupSheet", () => {
  const manualGroup: ProxyGroup = {
    id: "pg-1",
    name: "Asia Select",
    engine: "xray",
    origin: { kind: "user" },
    mode: "manual",
    membership: { kind: "explicit" },
    members: [
      {
        key: "m1",
        profileId: "p1",
        identity: { protocol: "vless", address: "asia1.example", port: 443, remarks: "Tokyo 1" },
      },
      {
        key: "m2",
        profileId: "p2",
        identity: {
          protocol: "vless",
          address: "asia2.example",
          port: 443,
          remarks: "Singapore 1",
        },
      },
      {
        key: "m3",
        profileId: null,
        identity: { protocol: "trojan", address: "asia3.example", port: 443, remarks: "Seoul 1" },
      },
    ],
    selectedMemberKey: "m2",
    singboxOptions: null,
  };

  const autoGroup: ProxyGroup = {
    id: "pg-sub",
    name: "Provider Auto",
    engine: "sing-box",
    origin: { kind: "subscription", subId: "sub-1", sourceTag: "auto" },
    mode: "autoLatency",
    membership: { kind: "explicit" },
    members: [
      {
        key: "m1",
        profileId: "p1",
        identity: { protocol: "vless", address: "asia1.example", port: 443, remarks: "Tokyo 1" },
      },
    ],
    selectedMemberKey: null,
    singboxOptions: null,
  };

  it("renders manual member rows with selection indicators and dimmed unavailable members", () => {
    useAppStore.setState({
      activeTarget: null,
      groupRuntimes: {
        "pg-1": {
          groupId: "pg-1",
          desiredMemberKey: "m2",
          effectiveMemberKey: "m1",
          members: [{ memberKey: "m1", delayMs: 45, alive: true }],
          stale: false,
        },
      },
      profiles: [],
      testResults: {},
      settings: EMPTY_SETTINGS,
    });

    const html = renderToStaticMarkup(
      <ProxyGroupSheet
        group={manualGroup}
        onClose={() => {}}
        onEdit={() => {}}
        onClone={() => {}}
        onDelete={() => {}}
      />,
    );

    expect(html).toContain("Asia Select");
    expect(html).toContain("proxyGroups.mode.manual");
    expect(html).toContain("xray");
    expect(html).toContain("Tokyo 1");
    expect(html).toContain("Singapore 1");
    expect(html).toContain("Seoul 1");
    expect(html).toContain("proxyGroups.sheet.memberUnavailable");
    expect(html).not.toContain("proxyGroups.sheet.status.applying");
    expect(html).not.toContain('role="listbox"');
    expect(html).toContain("proxyGroups.sheet.activate");
    expect(html).toContain("proxyGroups.sheet.edit");
    expect(html).toContain("proxyGroups.sheet.delete");
    expect(html).not.toContain("proxyGroups.sheet.cloneToEdit");
  });

  it("highlights effective member with current badge in auto latency mode", () => {
    const runtime = {
      groupId: "pg-sub",
      effectiveMemberKey: "m1",
      members: [{ memberKey: "m1", delayMs: 38, alive: true }],
      stale: false,
    };

    const html = renderToStaticMarkup(
      <ProxyGroupSheet
        group={autoGroup}
        runtime={runtime}
        onClose={() => {}}
        onEdit={() => {}}
        onClone={() => {}}
        onDelete={() => {}}
      />,
    );

    expect(html).toContain("Provider Auto");
    expect(html).toContain("proxyGroups.mode.auto");
    expect(html).toContain("proxyGroups.sheet.status.current");
    expect(html).toContain("proxyGroups.sheet.subscriptionBanner");
    expect(html).toContain("proxyGroups.sheet.probeSummary");
  });

  it("shows clone-to-edit without edit or delete for subscription-origin groups", () => {
    const html = renderToStaticMarkup(
      <ProxyGroupSheet
        group={autoGroup}
        onClose={() => {}}
        onEdit={() => {}}
        onClone={() => {}}
        onDelete={() => {}}
      />,
    );

    expect(html).toContain("proxyGroups.sheet.cloneToEdit");
    expect(html).not.toMatch(/proxyGroups\.sheet\.clone<\/div>/);
    expect(html).not.toContain("proxyGroups.sheet.edit");
    expect(html).not.toContain("proxyGroups.sheet.delete");
  });

  it("shows unhealthy badge when member alive is false", () => {
    const runtime = {
      groupId: "pg-sub",
      effectiveMemberKey: "m1",
      members: [{ memberKey: "m1", delayMs: null, alive: false, lastError: "timeout" }],
      stale: false,
    };

    const html = renderToStaticMarkup(
      <ProxyGroupSheet
        group={autoGroup}
        runtime={runtime}
        onClose={() => {}}
        onEdit={() => {}}
        onClone={() => {}}
        onDelete={() => {}}
      />,
    );

    expect(html).toContain("proxyGroups.sheet.status.unhealthy");
    expect(html).toContain("timeout");
  });

  it("labels the stale runtime's member as last-known and hides unverified fallback", () => {
    // In manualGroup: m2 is desired, m1 was effective before the runtime went stale
    const runtime = {
      groupId: "pg-1",
      desiredMemberKey: "m2",
      effectiveMemberKey: "m1",
      members: [],
      error: null,
      stale: true,
    };

    const html = renderToStaticMarkup(
      <ProxyGroupSheet group={manualGroup} runtime={runtime} onClose={() => {}} />,
    );

    expect(html).toContain("proxyGroups.sheet.status.stale");
    expect(html).toContain("proxyGroups.sheet.status.desired");
    // The last observed member is last-known, not current, and the stale state
    // leaves the fallback unverified, so no fallback chip is fabricated.
    expect(html).toContain("proxyGroups.sheet.status.lastKnown");
    expect(html).not.toContain("proxyGroups.sheet.status.current");
    expect(html).not.toContain("proxyGroups.sheet.status.fallback");
    // When onEdit/onClone/onDelete are not passed, actions are omitted
    expect(html).not.toContain("proxyGroups.sheet.edit");
    expect(html).not.toContain("proxyGroups.sheet.delete");
  });

  it("shows the stale warning alongside the error banner", () => {
    const runtime = {
      groupId: "pg-1",
      desiredMemberKey: "m2",
      effectiveMemberKey: "m1",
      members: [],
      error: "Core failed to start observatory",
      stale: true,
    };

    const html = renderToStaticMarkup(
      <ProxyGroupSheet group={manualGroup} runtime={runtime} onClose={() => {}} />,
    );

    expect(html).toContain("Core failed to start observatory");
    expect(html).toContain("proxyGroups.sheet.status.stale");
    expect(html).toContain("proxyGroups.sheet.status.lastKnown");
  });

  it("renders group-level runtime error banner and no fabricated current when effective is null", () => {
    const runtime = {
      groupId: "pg-1",
      desiredMemberKey: "m2",
      effectiveMemberKey: null,
      members: [],
      error: "Core failed to start observatory",
      stale: false,
    };

    const html = renderToStaticMarkup(
      <ProxyGroupSheet group={manualGroup} runtime={runtime} onClose={() => {}} />,
    );

    expect(html).toContain("Core failed to start observatory");
    expect(html).toContain("proxyGroups.sheet.status.desired");
    expect(html).not.toContain("proxyGroups.sheet.status.current");
  });
});
