import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { ProxyGroup } from "../../../generated/bindings";
import { useAppStore } from "../../../store/useAppStore";
import { ProxyGroupEditor } from "../ProxyGroupEditor";

describe("ProxyGroupEditor", () => {
  const existingGroup: ProxyGroup = {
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
    ],
    selectedMemberKey: "m1",
    singboxOptions: null,
  };

  const subscriptionGroup: ProxyGroup = {
    id: "pg-sub",
    name: "Sub Group",
    engine: "sing-box",
    origin: { kind: "subscription", subId: "sub-1", sourceTag: "sub-tag" },
    mode: "autoLatency",
    membership: { kind: "explicit" },
    members: [],
    selectedMemberKey: null,
    singboxOptions: null,
  };

  it("renders new proxy group form with engine, mode, and membership options", () => {
    useAppStore.setState({
      profiles: [],
      groups: [{ id: "g1", name: "Main", subId: null }],
      subscriptions: [],
      coreResolutions: {},
    });

    const html = renderToStaticMarkup(
      <ProxyGroupEditor open={true} group={null} onClose={() => {}} />,
    );

    expect(html).toContain("proxyGroups.editor.newTitle");
    expect(html).toContain("proxyGroups.editor.name");
    expect(html).toContain("proxyGroups.editor.nameHint");
    expect(html).toContain("Xray");
    expect(html).toContain("sing");
    expect(html).toContain("proxyGroups.mode.manual");
    expect(html).toContain("proxyGroups.mode.auto");
    expect(html).toContain("proxyGroups.editor.membership.explicit");
    expect(html).toContain("proxyGroups.editor.membership.folder");
    expect(html).toContain("proxyGroups.editor.membership.subscription");
    expect(html).toContain("proxyGroups.editor.addMember");
  });

  it("shows structural change restart warning when editing an existing group", () => {
    useAppStore.setState({
      profiles: [],
      groups: [],
      subscriptions: [],
      coreResolutions: {},
    });

    const html = renderToStaticMarkup(
      <ProxyGroupEditor open={true} group={existingGroup} onClose={() => {}} />,
    );

    expect(html).toContain("proxyGroups.editor.editTitle");
    expect(html).toContain("proxyGroups.editor.restartWarning");
    expect(html).toContain("Asia Select");
    expect(html).toContain("Tokyo 1");
  });

  it("shows read-only notice and clone button for subscription-origin groups", () => {
    useAppStore.setState({
      profiles: [],
      groups: [],
      subscriptions: [],
      coreResolutions: {},
    });

    const html = renderToStaticMarkup(
      <ProxyGroupEditor
        open={true}
        group={subscriptionGroup}
        onClose={() => {}}
        onClone={() => {}}
      />,
    );

    expect(html).toContain("proxyGroups.editor.readOnlyNotice");
    expect(html).toContain("proxyGroups.sheet.cloneToEdit");
    expect(html).not.toMatch(/proxyGroups\.sheet\.clone<\/button>/);
    expect(html).not.toContain("proxyGroups.editor.save");
  });
});
