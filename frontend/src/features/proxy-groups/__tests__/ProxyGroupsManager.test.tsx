import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import { I18nProvider } from "../../../i18n";
import type { ProxyGroup } from "../../../lib/bridge";
import { ProxyGroupsManager } from "../ProxyGroupsSheet";

// A mutable stand-in store: the real zustand store's server snapshot is
// frozen at creation, so SSR renders would never see the seeded groups.
type MockState = {
  proxyGroups: ProxyGroup[];
  activeTarget: unknown;
  profiles: unknown[];
  groups: unknown[];
  subscriptions: unknown[];
  ruleBlocks: unknown[];
  routes: unknown[];
  assetFiles: unknown[];
  settings: Record<string, unknown>;
  activeId: null;
  version: number;
  stateRevision: number;
  testResults: Record<string, unknown>;
  setActiveTarget: () => void;
};

vi.mock("../../../store/useAppStore", () => {
  const state: MockState = {
    proxyGroups: [],
    activeTarget: null,
    profiles: [],
    groups: [],
    subscriptions: [],
    ruleBlocks: [],
    routes: [],
    assetFiles: [],
    settings: {},
    activeId: null,
    version: 1,
    stateRevision: 0,
    testResults: {},
    setActiveTarget: () => {},
  };
  const useAppStore = (selector: (s: MockState) => unknown) => selector(state);
  (useAppStore as unknown as { __state: MockState }).__state = state;
  return { useAppStore };
});

import { useAppStore } from "../../../store/useAppStore";

const state = (useAppStore as unknown as { __state: MockState }).__state;

// Validation must stay behind the active guard; the mock records any call.
// (SSR renders run no effects, so this pins the wiring, not the effect.)
const { validateProxyGroups } = vi.hoisted(() => ({
  validateProxyGroups: vi.fn(async () => [] as string[]),
}));
vi.mock("../../../lib/bridge-provider", () => ({
  bridge: {
    validateProxyGroups,
    resolveProxyGroupMembers: async () => null,
  },
}));

const group = (patch: Partial<ProxyGroup> = {}): ProxyGroup =>
  ({
    id: "pg1",
    name: "Fast lane",
    engine: "xray",
    origin: { kind: "user" },
    mode: "manual",
    membership: { kind: "explicit" },
    members: [],
    selectedMemberKey: null,
    probeUrl: null,
    probeIntervalSecs: null,
    ...patch,
  }) as ProxyGroup;

function render() {
  return renderToStaticMarkup(
    <I18nProvider>
      <ProxyGroupsManager />
    </I18nProvider>,
  );
}

describe("ProxyGroupsManager", () => {
  it("lists proxy groups without a competing create button of its own", () => {
    state.proxyGroups = [group()];
    const html = render();
    expect(html).toContain("Fast lane");
    // Creation comes from the screen's contextual "+" only.
    expect(html).not.toContain("New proxy group");
  });

  it("gives each proxy-group row the edit and overflow affordances of a profile row", () => {
    state.proxyGroups = [group()];
    const html = render();
    expect(html).toContain('title="Edit"');
    expect(html).toContain('title="More"');
    // The overflow sheet owns "use"; the row no longer carries its own play button.
    expect(html).not.toContain('title="Use as active target"');
  });

  it("shows the compact auto mode and ranks only available members' measurements", () => {
    const member = (id: string, withdrawn = false) => ({
      key: id,
      profileId: id,
      withdrawn,
      sourceTag: null,
      identity: { protocol: "trojan" as const, address: "node.example", port: 443, remarks: id },
    });
    state.proxyGroups = [group({ mode: "autoLatency", members: [member("a"), member("b", true)] })];
    state.testResults = { a: { ping: 42 }, b: { ping: 1 } };
    const html = render();
    expect(html).toContain("Auto ·");
    expect(html).not.toContain("Auto (lowest latency)");
    expect(html).toContain("42 ms");
    expect(html).not.toContain(">1 ms<");
    state.testResults = {};
  });

  it("does not make the group rows draggable", () => {
    state.proxyGroups = [group(), group({ id: "pg2", name: "Second" })];
    const html = render();
    expect(html).not.toContain("lr-drag");
  });

  it("shows the shared empty state (and still no create button) when there are none", () => {
    state.proxyGroups = [];
    const html = render();
    // The same Card-based EmptyState the profile list uses, not a bare hint div.
    expect(html).toContain("card flat");
    expect(html).toContain("No proxy groups yet.");
    expect(html).toContain("Use + to create one");
    expect(html).not.toContain("New proxy group");
    // The explanatory hint would repeat the empty state.
    expect(html).not.toContain("A proxy group runs several profiles");
  });

  it("does not validate proxy groups while inactive", () => {
    state.proxyGroups = [group()];
    validateProxyGroups.mockClear();
    const html = renderToStaticMarkup(
      <I18nProvider>
        <ProxyGroupsManager active={false} />
      </I18nProvider>,
    );
    expect(html).toContain("Fast lane");
    expect(validateProxyGroups).not.toHaveBeenCalled();
  });
});
