import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { ProxyGroup } from "../../../generated/bindings";
import { ProxyGroupActionsSheet } from "../ProxyGroupActionsSheet";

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

const subGroup: ProxyGroup = {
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

/** Renders the sheet with every action wired, as Profiles does. */
function renderSheet(group: ProxyGroup) {
  return renderToStaticMarkup(
    <ProxyGroupActionsSheet
      group={group}
      onClose={() => {}}
      onActivate={() => {}}
      onMembers={() => {}}
      onEdit={() => {}}
      onClone={() => {}}
      onDelete={() => {}}
    />,
  );
}

describe("ProxyGroupActionsSheet", () => {
  it("titles the sheet with the group name", () => {
    expect(renderSheet(userGroup)).toContain("Asia Select");
  });

  it("shows Activate, Members, Edit, Clone and Delete for a user-origin group", () => {
    const html = renderSheet(userGroup);
    for (const key of [
      "proxyGroups.sheet.activate",
      "proxyGroups.sheet.members",
      "proxyGroups.sheet.edit",
      "proxyGroups.sheet.clone",
      "proxyGroups.sheet.delete",
    ]) {
      expect(html).toContain(key);
    }
    // The plain clone label is used for user groups, not the subscription one.
    expect(html).not.toContain("proxyGroups.sheet.cloneToEdit");
  });

  it("shows Edit for a user-origin group (regression)", () => {
    expect(renderSheet(userGroup)).toContain("proxyGroups.sheet.edit");
  });

  it("shows Activate, Members and Clone-to-edit for a subscription-origin group", () => {
    const html = renderSheet(subGroup);
    expect(html).toContain("proxyGroups.sheet.activate");
    expect(html).toContain("proxyGroups.sheet.members");
    expect(html).toContain("proxyGroups.sheet.cloneToEdit");
    expect(html).not.toContain("proxyGroups.sheet.edit");
    expect(html).not.toContain("proxyGroups.sheet.delete");
  });
});
