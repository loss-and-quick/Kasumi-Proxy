import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { ProxyGroupRuntimeStatus } from "../../../generated/bindings";
import type { ProxyGroupMember } from "../../../lib/bridge";
import { emptyProfile } from "../../../lib/profile-utils";
import { useAppStore } from "../../../store/useAppStore";
import { ProxyGroupMemberRow } from "../ProxyGroupMemberRow";

function profile(id: string, remarks: string) {
  const p = emptyProfile("trojan");
  p.meta = { ...p.meta, id, remarks };
  return p;
}

const member = (patch: Partial<ProxyGroupMember>): ProxyGroupMember =>
  ({
    key: "k-b",
    profileId: "p-b",
    identity: { protocol: "trojan", address: "b.example", port: 443, remarks: "Node B" },
    sourceTag: null,
    ...patch,
  }) as ProxyGroupMember;

const runtime: ProxyGroupRuntimeStatus = {
  groupId: "pg1",
  mode: "manual",
  desiredMemberKey: "k-b",
  effectiveMemberKey: "k-a",
  effectiveKnown: true,
  error: "member unavailable",
  members: [{ memberKey: "k-b", alive: true, delayMs: 42, lastError: null, stale: true }],
  healthError: null,
  stale: true,
};

describe("ProxyGroupMemberRow", () => {
  it("shows desired beside the failed-switch reason and member health", () => {
    useAppStore.setState({ profiles: [profile("p-a", "Node A"), profile("p-b", "Node B")] });
    const html = renderToStaticMarkup(
      <ProxyGroupMemberRow member={member({})} runtime={runtime} onSwitch={() => {}} />,
    );
    expect(html).toContain("Node B");
    expect(html).toContain("proxyGroups.member.desired");
    expect(html).toContain("proxyGroups.member.switchFailed");
    expect(html).toContain("42");
    expect(html).toContain("proxyGroups.member.stale");
  });

  it("keeps the effective member switchable while the desire differs", () => {
    useAppStore.setState({ profiles: [profile("p-a", "Node A"), profile("p-b", "Node B")] });
    const effectiveMember = member({
      key: "k-a",
      profileId: "p-a",
      identity: { protocol: "trojan", address: "a.example", port: 443, remarks: "Node A" },
    });
    const html = renderToStaticMarkup(
      <ProxyGroupMemberRow member={effectiveMember} runtime={runtime} onSwitch={() => {}} />,
    );
    expect(html).toContain("proxyGroups.member.switch");
    expect(html).not.toContain("disabled");
  });

  it("renders the draft selection as a native radio", () => {
    useAppStore.setState({ profiles: [profile("p-b", "Node B")] });
    const html = renderToStaticMarkup(
      <ProxyGroupMemberRow
        member={member({})}
        draftSelected
        radioName="members-radio"
        onSelectDraft={() => {}}
      />,
    );
    expect(html).toContain('type="radio"');
    expect(html).toContain('name="members-radio"');
    expect(html).toContain("checked");
  });

  it("disables the live switch for an unavailable member", () => {
    useAppStore.setState({ profiles: [profile("p-a", "Node A")] });
    const html = renderToStaticMarkup(
      <ProxyGroupMemberRow
        member={member({ profileId: null })}
        runtime={runtime}
        onSwitch={() => {}}
      />,
    );
    expect(html).toContain("proxyGroups.member.unavailable");
    expect(html).toContain("disabled");
  });
});
