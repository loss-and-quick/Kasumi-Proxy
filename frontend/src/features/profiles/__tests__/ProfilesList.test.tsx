import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { Profile, ProxyGroup, TestKind } from "../../../generated/bindings";
import { ProfilesList } from "../ProfilesList";

const userGroup: ProxyGroup = {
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

/** Renders the list and returns its markup (no DOM in node tests). */
function renderList(handlers: Partial<Parameters<typeof ProfilesList>[0]> = {}) {
  return renderToStaticMarkup(
    <ProfilesList
      groups={[]}
      byGroup={{}}
      proxyGroups={[userGroup]}
      activeId={null}
      bulkMode={false}
      selected={{}}
      emptyText="no results"
      onToggleSelected={() => {}}
      onToggleGroup={() => {}}
      onUse={() => {}}
      onEdit={() => {}}
      onMore={() => {}}
      onShowTestLog={(_profile: Profile, _kind: TestKind) => {}}
      {...handlers}
    />,
  );
}

describe("ProfilesList proxy-groups section", () => {
  it("renders the section with a create button on the All tab", () => {
    const html = renderList({ onCreateProxyGroup: () => {} });
    expect(html).toContain("proxyGroups.title");
    expect(html).toContain("proxyGroups.create");
    expect(html).toContain("Asia Select");
  });

  it("renders nothing for the proxy-groups section on a folder tab", () => {
    // onCreateProxyGroup omitted, exactly as Profiles passes on folder tabs.
    const html = renderList({});
    expect(html).not.toContain("proxyGroups.title");
    expect(html).not.toContain("proxyGroups.create");
    expect(html).not.toContain("Asia Select");
  });

  it("gives each group row an Edit button above more_vert and no chevron", () => {
    const html = renderList({ onCreateProxyGroup: () => {}, onEditProxyGroup: () => {} });
    expect(html).toContain('title="profiles.row.edit"');
    expect(html).toContain('title="profiles.row.more"');
    expect(html).not.toContain("chevron_right");
  });
});
