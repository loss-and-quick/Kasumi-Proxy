import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { I18nProvider } from "../../../i18n";
import type { ProxyGroup } from "../../../lib/bridge";
import { ProxyGroupActionsSheet } from "../ProxyGroupActionsSheet";

// A mutable stand-in store: the real zustand store's server snapshot is frozen
// at creation, so SSR renders would never see a test's seeded state.
type MockState = {
  proxyGroups: ProxyGroup[];
  activeTarget: { kind: string; id: string } | null;
  pinging: Set<string>;
  speedTesting: Set<string>;
  stateRevision: number;
  profiles: unknown[];
  groups: unknown[];
  subscriptions: unknown[];
  ruleBlocks: unknown[];
  routes: unknown[];
  assetFiles: unknown[];
  settings: Record<string, unknown>;
  activeId: null;
  version: number;
  setActiveTarget: () => void;
  notify: () => void;
  testProfiles: () => Promise<void>;
};

vi.mock("../../../store/useAppStore", () => {
  const state: MockState = {
    proxyGroups: [],
    activeTarget: null,
    pinging: new Set(),
    speedTesting: new Set(),
    stateRevision: 1,
    profiles: [],
    groups: [],
    subscriptions: [],
    ruleBlocks: [],
    routes: [],
    assetFiles: [],
    settings: {},
    activeId: null,
    version: 1,
    setActiveTarget: () => {},
    notify: () => {},
    testProfiles: async () => {},
  };
  const useAppStore = (selector: (s: MockState) => unknown) => selector(state);
  (useAppStore as unknown as { __state: MockState }).__state = state;
  (useAppStore as unknown as { getState: () => MockState }).getState = () => state;
  return { useAppStore };
});

import { useAppStore } from "../../../store/useAppStore";

const state = (useAppStore as unknown as { __state: MockState }).__state;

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

function render(target: ProxyGroup) {
  return renderToStaticMarkup(
    <I18nProvider>
      <ProxyGroupActionsSheet
        group={target}
        onClose={() => {}}
        onEdit={() => {}}
        onClone={() => {}}
        onDeleted={() => {}}
      />
    </I18nProvider>,
  );
}

describe("ProxyGroupActionsSheet", () => {
  beforeEach(() => {
    state.proxyGroups = [group()];
    state.activeTarget = null;
    state.pinging = new Set();
    state.speedTesting = new Set();
  });

  it("offers the actions a profile row has where the domain has an equivalent", () => {
    const html = render(group());
    expect(html).toContain("Use as active target");
    expect(html).toContain("Edit");
    expect(html).toContain("Ping members");
    expect(html).toContain("Clone");
    expect(html).toContain("Delete");
  });

  it("keeps ping disabled with a reason until members are resolved", () => {
    const html = render(group());
    expect(html).toContain("Resolving members…");
    const ping = html.indexOf("Ping members");
    expect(ping).toBeGreaterThan(0);
    // The disabled attribute belongs to the ping action's own button.
    const button = html.lastIndexOf("<button", ping);
    expect(html.slice(button, ping)).toContain("disabled");
  });

  it("shows a provider-owned group as view-only and not deletable", () => {
    const html = render(group({ origin: { kind: "subscription", subId: "s1" } }));
    expect(html).toContain("View");
    expect(html).not.toContain(">Delete<");
  });

  it("drops the use action for the already active group", () => {
    state.activeTarget = { kind: "proxyGroup", id: "pg1" };
    const html = render(group());
    expect(html).not.toContain("Use as active target");
  });
});
