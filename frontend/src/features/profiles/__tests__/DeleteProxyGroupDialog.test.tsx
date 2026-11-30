import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { ProxyGroup } from "../../../generated/bindings";
import { DeleteProxyGroupDialog } from "../DeleteProxyGroupDialog";

describe("DeleteProxyGroupDialog", () => {
  const group: ProxyGroup = {
    id: "pg-delete",
    name: "Target Group",
    engine: "xray",
    origin: { kind: "user" },
    mode: "manual",
    membership: { kind: "explicit" },
    members: [],
    selectedMemberKey: null,
    singboxOptions: null,
  };

  it("renders group name and lists usages when group is active or referenced", () => {
    const usage = {
      isActive: true,
      attachedRoutes: [{ id: "r1", name: "Main Route", proxyGroups: ["pg-delete"] }],
      finalTargetRoutes: [
        {
          id: "r1",
          name: "Main Route",
          finalTarget: { kind: "proxyGroup" as const, id: "pg-delete" },
        },
      ],
      referencingRules: [{ routeName: "Main Route", ruleRemarks: "Video to Target" }],
    };

    const html = renderToStaticMarkup(
      <DeleteProxyGroupDialog
        group={group}
        usage={usage}
        onClose={() => {}}
        onConfirm={() => {}}
      />,
    );

    expect(html).toContain("proxyGroups.delete.title");
    expect(html).toContain("proxyGroups.delete.body");
    expect(html).not.toMatch(/<b[\s>]/);
    expect(html).toContain("proxyGroups.delete.activeWarning");
    expect(html).toContain("proxyGroups.delete.routesWarning");
    expect(html).toContain("proxyGroups.delete.finalWarning");
    expect(html).toContain("proxyGroups.delete.rulesWarning");
    expect(html).toContain("profiles.confirmDel.delete");
    expect(html).toContain("profiles.confirmDelGroup.cancel");
  });

  it("renders rules warning for unattached rule block", () => {
    const usage = {
      isActive: false,
      attachedRoutes: [],
      finalTargetRoutes: [],
      referencingRules: [{ routeName: "Library Block", ruleRemarks: "Rule In Block" }],
    };

    const html = renderToStaticMarkup(
      <DeleteProxyGroupDialog
        group={group}
        usage={usage}
        onClose={() => {}}
        onConfirm={() => {}}
      />,
    );

    expect(html).toContain("proxyGroups.delete.rulesWarning");
  });
});
