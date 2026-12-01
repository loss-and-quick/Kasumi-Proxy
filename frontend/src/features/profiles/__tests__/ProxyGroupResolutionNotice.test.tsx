import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { Profile, ResolvedProxyGroupMembers } from "../../../generated/bindings";
import { emptyProfile } from "../../../lib/profile-utils";
import { ProxyGroupResolutionNotice } from "../ProxyGroupResolutionNotice";

describe("ProxyGroupResolutionNotice", () => {
  it("renders excluded count, localized reasons, and the member limit warning", () => {
    const profile: Profile = {
      ...emptyProfile("vless"),
      meta: { id: "p1", remarks: "Conflict node", groupId: "g1" },
    };
    const resolution: ResolvedProxyGroupMembers = {
      members: [],
      excluded: [{ profileId: "p1", reason: "coreConflict" }],
      truncated: true,
    };

    const html = renderToStaticMarkup(
      <ProxyGroupResolutionNotice
        resolution={resolution}
        profiles={[profile]}
        engine="xray"
        limit={2}
      />,
    );

    expect(html).toContain("proxyGroups.sheet.excludedHint");
    expect(html).toContain("Conflict node");
    expect(html).toContain("proxyGroups.editor.coreConflict");
    expect(html).toContain("proxyGroups.sheet.memberLimitReached");
  });
});
