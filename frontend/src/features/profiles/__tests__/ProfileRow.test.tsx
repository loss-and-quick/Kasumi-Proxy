// @vitest-environment jsdom

import { act } from "react";
import { createRoot } from "react-dom/client";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { Profile } from "../../../generated/bindings";
import { emptyProfile } from "../../../lib/profile-utils";
import { syncMinuteNow } from "../../../lib/useMinuteNow";
import { useAppStore } from "../../../store/useAppStore";

type ProfileTest = {
  ping: number | null;
  speed: number | null;
  pingMeasuredAt: number | null;
  speedMeasuredAt: number | null;
  pingRestored: boolean;
  speedRestored: boolean;
};

import { ProfileRow } from "../ProfileRow";

vi.mock("../../../store/useAppStore", () => {
  const state = {
    pinging: new Set<string>(),
    speedTesting: new Set<string>(),
    testResults: {} as Record<string, ProfileTest>,
    coreResolutions: {} as Record<string, unknown>,
  };
  const useAppStore = (selector: (s: typeof state) => unknown) => selector(state);
  (useAppStore as typeof useAppStore & { __state: typeof state }).__state = state;
  return { useAppStore };
});

type MockStore = (selector: (s: Record<string, unknown>) => unknown) => unknown;
type MockStoreWithState = MockStore & {
  __state: {
    pinging: Set<string>;
    speedTesting: Set<string>;
    testResults: Record<string, ProfileTest>;
    coreResolutions: Record<string, unknown>;
  };
};

function makeProfile(id: string): Profile {
  const base = emptyProfile("vless") as Extract<Profile, { protocol: "vless" }>;
  return {
    ...base,
    meta: { ...base.meta, id, remarks: "Test node", groupId: "g1" },
    endpoint: { ...base.endpoint, address: "example.com", port: 443 },
  };
}

function renderRow(profile: Profile) {
  return renderToStaticMarkup(
    <ProfileRow
      profile={profile}
      active={false}
      bulkMode={false}
      selected={false}
      onToggleSelected={() => {}}
      onUse={() => {}}
      onEdit={() => {}}
      onMore={() => {}}
      onShowTestLog={() => {}}
    />,
  );
}

describe("ProfileRow", () => {
  it("shows age for a restored result and no age for a fresh result", () => {
    const store = useAppStore as unknown as MockStoreWithState;
    const profile = makeProfile("p1");

    store.__state.pinging = new Set();
    store.__state.speedTesting = new Set();
    store.__state.coreResolutions = {};
    store.__state.testResults = {
      p1: {
        ping: 120,
        speed: null,
        pingMeasuredAt: Date.now() - 5 * 60_000,
        speedMeasuredAt: null,
        pingRestored: true,
        speedRestored: false,
      },
    };

    const restoredHtml = renderRow(profile);
    expect(restoredHtml).toContain("profiles.ping.storedResult");
    expect(restoredHtml).toMatch(/time\.ago|time\.now/);

    store.__state.testResults = {
      p1: {
        ping: 120,
        speed: null,
        pingMeasuredAt: Date.now(),
        speedMeasuredAt: null,
        pingRestored: false,
        speedRestored: false,
      },
    };

    const freshHtml = renderRow(profile);
    expect(freshHtml).not.toContain("profiles.ping.storedResult");
    expect(freshHtml).not.toMatch(/>time\.(ago|now)</);
  });

  it("updates restored age on the minute clock tick without an external re-render", () => {
    vi.useFakeTimers();
    const base = 1_700_000_000_000 - (1_700_000_000_000 % 60_000);
    vi.setSystemTime(base);
    syncMinuteNow(base);

    const store = useAppStore as unknown as MockStoreWithState;
    const profile = makeProfile("p1");
    store.__state.pinging = new Set();
    store.__state.speedTesting = new Set();
    store.__state.coreResolutions = {};
    store.__state.testResults = {
      p1: {
        ping: 120,
        speed: null,
        pingMeasuredAt: base - 30_000,
        speedMeasuredAt: null,
        pingRestored: true,
        speedRestored: false,
      },
    };

    const container = document.createElement("div");
    document.body.appendChild(container);
    const root = createRoot(container);
    try {
      act(() => {
        root.render(
          <ProfileRow
            profile={profile}
            active={false}
            bulkMode={false}
            selected={false}
            onToggleSelected={() => {}}
            onUse={() => {}}
            onEdit={() => {}}
            onMore={() => {}}
            onShowTestLog={() => {}}
          />,
        );
      });

      expect(container.textContent).toContain("time.now");

      act(() => {
        vi.advanceTimersByTime(60_000);
      });

      expect(container.textContent).toContain("time.ago");
      expect(container.textContent).not.toContain("time.now");
    } finally {
      act(() => {
        root.unmount();
      });
      container.remove();
      vi.useRealTimers();
    }
  });
});
