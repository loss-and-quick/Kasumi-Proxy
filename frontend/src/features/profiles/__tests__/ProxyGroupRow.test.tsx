import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { ProxyGroup } from "../../../generated/bindings";
import { useAppStore } from "../../../store/useAppStore";
import { ProxyGroupRow } from "../ProxyGroupRow";

describe("ProxyGroupRow", () => {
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
    ],
    selectedMemberKey: "m1",
    singboxOptions: null,
  };

  const autoGroup: ProxyGroup = {
    id: "pg-sub",
    name: "Sub Auto",
    engine: "sing-box",
    origin: { kind: "subscription", subId: "sub-1", sourceTag: "auto-tag" },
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

  it("renders group name, mode badge, engine tag and member count", () => {
    const html = renderToStaticMarkup(
      <ProxyGroupRow
        group={manualGroup}
        runtime={{ groupId: manualGroup.id, effectiveMemberKey: "m1", members: [], stale: false }}
        onUse={() => {}}
        onMore={() => {}}
      />,
    );
    expect(html).toContain("Asia Select");
    expect(html).toContain("proxyGroups.mode.manual");
    expect(html).toContain("xray");
    expect(html).toContain("2");
    expect(html).toContain("Tokyo 1");
  });

  it("uses a neutral mode chip, never the active-row primary container", () => {
    const html = renderToStaticMarkup(
      <ProxyGroupRow group={manualGroup} onUse={() => {}} onMore={() => {}} />,
    );
    expect(html).toContain("tag mode-manual");
    // The badge must stay readable on an active row, so it avoids primary-container.
    expect(html).not.toContain("--primary-container)");
  });

  it("shows the active rail, background and checkmark when it is the active target", () => {
    const html = renderToStaticMarkup(
      <ProxyGroupRow group={manualGroup} active={true} onUse={() => {}} onMore={() => {}} />,
    );
    expect(html).toContain("var(--primary-container)");
    expect(html).toContain("var(--primary)");
    // The active check icon is the only 16px primary glyph in the row.
    expect(html).toContain("font-size:16px;color:var(--primary)");
  });

  it("shows subscription origin badge for imported groups", () => {
    useAppStore.setState({
      activeTarget: null,
      groupRuntimes: {},
      profiles: [],
      testResults: {},
    });

    const html = renderToStaticMarkup(
      <ProxyGroupRow group={autoGroup} onUse={() => {}} onMore={() => {}} />,
    );
    expect(html).toContain("Sub Auto");
    expect(html).toContain("proxyGroups.origin.subscription");
    expect(html).toContain("sing-box");
    expect(html).toContain("proxyGroups.mode.auto");
    expect(html).toContain("tag mode-auto");
  });

  it("ends the row with a more_vert action button instead of a chevron", () => {
    const html = renderToStaticMarkup(
      <ProxyGroupRow group={manualGroup} onUse={() => {}} onMore={() => {}} />,
    );
    // Icon renders the SVG glyph, so the action is identified by its button title.
    expect(html).toContain('title="profiles.row.more"');
    expect(html).not.toContain("chevron_right");
  });

  it("stacks an Edit button above more_vert for a user-origin group", () => {
    const html = renderToStaticMarkup(
      <ProxyGroupRow group={manualGroup} onUse={() => {}} onEdit={() => {}} onMore={() => {}} />,
    );
    expect(html).toContain('title="profiles.row.edit"');
    expect(html).toContain('title="profiles.row.more"');
    // Edit sits before more_vert in the trailing column.
    expect(html.indexOf('title="profiles.row.edit"')).toBeLessThan(
      html.indexOf('title="profiles.row.more"'),
    );
  });

  it("omits Edit for a subscription-origin group, which is read-only", () => {
    useAppStore.setState({ activeTarget: null, groupRuntimes: {}, profiles: [], testResults: {} });
    const html = renderToStaticMarkup(
      <ProxyGroupRow group={autoGroup} onUse={() => {}} onEdit={() => {}} onMore={() => {}} />,
    );
    expect(html).not.toContain('title="profiles.row.edit"');
    expect(html).toContain('title="profiles.row.more"');
  });
});
