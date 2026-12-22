import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { ProxyGroupRuntimeStatus } from "../../../generated/bindings";
import { I18nProvider } from "../../../i18n";
import type { ProxyGroupMember } from "../../../lib/bridge";
import { emptyProfile } from "../../../lib/profile-utils";
import { type ProfileTest, useAppStore } from "../../../store/useAppStore";
import { ProxyGroupMemberRow } from "../ProxyGroupMemberRow";

// A mutable stand-in store: SSR snapshots of the real zustand store are frozen
// at creation, so seeded test results would never reach the render.
vi.mock("../../../store/useAppStore", () => {
  const state: Record<string, unknown> = {
    profiles: [],
    groups: [],
    pinging: new Set<string>(),
    speedTesting: new Set<string>(),
    testResults: {},
  };
  const useAppStore = (selector: (s: typeof state) => unknown) => selector(state);
  (useAppStore as unknown as { setState: (patch: Record<string, unknown>) => void }).setState = (
    patch,
  ) => Object.assign(state, patch);
  return { useAppStore };
});

const testResult = (patch: Partial<ProfileTest> = {}): ProfileTest => ({
  ping: null,
  speed: null,
  pingMeasuredAt: null,
  speedMeasuredAt: null,
  pingRestored: false,
  speedRestored: false,
  ...patch,
});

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

  it("shows the member's test result apart from the core's runtime health", () => {
    useAppStore.setState({
      profiles: [profile("p-b", "Node B")],
      pinging: new Set(),
      speedTesting: new Set(),
      testResults: { "p-b": testResult({ ping: 42 }) },
    });
    const healthRuntime: ProxyGroupRuntimeStatus = {
      ...runtime,
      members: [{ memberKey: "k-b", alive: true, delayMs: 99, lastError: null, stale: false }],
    };
    const html = renderToStaticMarkup(
      <I18nProvider>
        <ProxyGroupMemberRow member={member({})} runtime={healthRuntime} />
      </I18nProvider>,
    );
    expect(html).toContain("Test result");
    expect(html).toContain("42 ms");
    // The health line keeps its own value: the two are not merged.
    expect(html).toContain("99 ms");
  });

  it("shows a stored test result even when the group has no runtime", () => {
    useAppStore.setState({
      profiles: [profile("p-b", "Node B")],
      pinging: new Set(),
      speedTesting: new Set(),
      testResults: { "p-b": testResult({ ping: 42 }) },
    });
    const html = renderToStaticMarkup(
      <I18nProvider>
        <ProxyGroupMemberRow member={member({})} />
      </I18nProvider>,
    );
    expect(html).toContain("Test result");
    expect(html).toContain("42 ms");
  });

  it("shows a failed test as err, not as core health", () => {
    useAppStore.setState({
      profiles: [profile("p-b", "Node B")],
      pinging: new Set(),
      speedTesting: new Set(),
      testResults: { "p-b": testResult({ ping: -1 }) },
    });
    const html = renderToStaticMarkup(<ProxyGroupMemberRow member={member({})} />);
    expect(html).toContain("ping-bad");
    expect(html).toContain(">err<");
  });

  it("shows a speed result and a running test spinner", () => {
    useAppStore.setState({
      profiles: [profile("p-b", "Node B")],
      pinging: new Set(["p-b"]),
      speedTesting: new Set(),
      testResults: { "p-b": testResult({ speed: 1_500_000 }) },
    });
    const html = renderToStaticMarkup(<ProxyGroupMemberRow member={member({})} />);
    expect(html).toContain("1.5 MB/s");
    expect(html).toContain("spin");
  });

  it("adds no test-result line before anything was tested", () => {
    useAppStore.setState({
      profiles: [profile("p-b", "Node B")],
      pinging: new Set(),
      speedTesting: new Set(),
      testResults: {},
    });
    const html = renderToStaticMarkup(<ProxyGroupMemberRow member={member({})} />);
    expect(html).not.toContain("Test result");
  });

  it("keeps the member's metrics compact on one wrapping line", () => {
    useAppStore.setState({
      profiles: [profile("p-b", "Node B")],
      pinging: new Set(),
      speedTesting: new Set(),
      testResults: {
        "p-b": testResult({
          ping: 42,
          speed: 1_500_000,
          pingMeasuredAt: Date.now() - 60_000,
          speedMeasuredAt: Date.now() - 120_000,
        }),
      },
    });
    const html = renderToStaticMarkup(
      <I18nProvider>
        <ProxyGroupMemberRow member={member({})} />
      </I18nProvider>,
    );
    expect(html).toContain("flex-direction:row");
    expect(html).toContain("flex-wrap:wrap");
    expect(html).toContain("42 ms");
    expect(html).toContain("1.5 MB/s");
  });

  it("offers logs for known member checks in both details and the editor", () => {
    useAppStore.setState({
      profiles: [profile("p-b", "Node B")],
      pinging: new Set(),
      speedTesting: new Set(),
      testResults: { "p-b": testResult({ ping: -1, pingKind: "realPing" }) },
    });
    const details = renderToStaticMarkup(
      <I18nProvider>
        <ProxyGroupMemberRow member={member({})} />
      </I18nProvider>,
    );
    expect(details).toContain("Show latest error log");

    const editor = renderToStaticMarkup(
      <I18nProvider>
        <ProxyGroupMemberRow member={member({})} onSelectDraft={() => {}} />
      </I18nProvider>,
    );
    expect(editor).toContain("Show latest error log");

    // A legacy result with no attribution must not open another run's log.
    useAppStore.setState({ testResults: { "p-b": testResult({ ping: -1 }) } });
    const unknown = renderToStaticMarkup(
      <I18nProvider>
        <ProxyGroupMemberRow member={member({})} />
      </I18nProvider>,
    );
    expect(unknown).not.toContain("Show latest error log");
  });
});
