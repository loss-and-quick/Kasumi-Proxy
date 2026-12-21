import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Profile } from "../../../generated/bindings";
import { I18nProvider } from "../../../i18n";
import { emptyProfile } from "../../../lib/profile-utils";
import { syncMinuteNow } from "../../../lib/useMinuteNow";
import { useAppStore } from "../../../store/useAppStore";
import { ProfileRow } from "../ProfileRow";

type ProfileTest = {
  ping: number | null;
  speed: number | null;
  pingMeasuredAt: number | null;
  speedMeasuredAt: number | null;
  pingRestored: boolean;
  speedRestored: boolean;
  pingKind?: "tcpPing" | "realPing" | null;
};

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

function renderRow(profile: Profile, onShowTestLog: (kind: string) => void = () => {}) {
  return renderToStaticMarkup(
    <I18nProvider>
      <ProfileRow
        profile={profile}
        active={false}
        bulkMode={false}
        selected={false}
        onToggleSelected={() => {}}
        onUse={() => {}}
        onEdit={() => {}}
        onMore={() => {}}
        onShowTestLog={onShowTestLog}
      />
    </I18nProvider>,
  );
}

function seed(results: Record<string, ProfileTest>) {
  const store = useAppStore as unknown as MockStoreWithState;
  store.__state.pinging = new Set();
  store.__state.speedTesting = new Set();
  store.__state.coreResolutions = {};
  store.__state.testResults = results;
}

afterEach(() => {
  vi.useRealTimers();
  syncMinuteNow();
});

describe("ProfileRow", () => {
  it("shows an age for a restored result and for a fresh one alike", () => {
    const base = Date.now();
    syncMinuteNow(base);
    const profile = makeProfile("p1");

    seed({
      p1: {
        ping: 120,
        speed: null,
        pingMeasuredAt: base - 5 * 60_000,
        speedMeasuredAt: null,
        pingRestored: true,
        speedRestored: false,
        pingKind: "realPing",
      },
    });
    const restoredHtml = renderRow(profile);
    expect(restoredHtml).toContain("Stored result");
    expect(restoredHtml).toContain("5m ago");

    seed({
      p1: {
        ping: 120,
        speed: null,
        pingMeasuredAt: base,
        speedMeasuredAt: null,
        pingRestored: false,
        speedRestored: false,
        pingKind: "realPing",
      },
    });
    const freshHtml = renderRow(profile);
    expect(freshHtml).not.toContain("Stored result");
    expect(freshHtml).toContain(">now<");
  });

  it("updates the age from the shared minute clock without depending on render time", () => {
    vi.useFakeTimers();
    const base = 1_700_000_000_000 - (1_700_000_000_000 % 60_000);
    vi.setSystemTime(base);
    syncMinuteNow(base);

    const profile = makeProfile("p1");
    seed({
      p1: {
        ping: 120,
        speed: null,
        pingMeasuredAt: base - 30_000,
        speedMeasuredAt: null,
        pingRestored: true,
        speedRestored: false,
      },
    });

    expect(renderRow(profile)).toContain(">now<");

    syncMinuteNow(base + 60_000);
    const afterTick = renderRow(profile);
    expect(afterTick).toContain("1m ago");
    expect(afterTick).not.toContain(">now<");
  });

  it("keeps ping and speed ages independent, including a 0 ms ping", () => {
    const base = Date.now();
    syncMinuteNow(base);
    const profile = makeProfile("p1");
    seed({
      p1: {
        ping: 0,
        speed: 1_500_000,
        pingMeasuredAt: base - 5 * 60_000,
        speedMeasuredAt: base - 2 * 60_000,
        pingRestored: true,
        speedRestored: true,
        pingKind: "tcpPing",
      },
    });

    const html = renderRow(profile);
    // A 0 ms ping is a real result, not a missing one.
    expect(html).toContain("0 ms");
    const pingAt = html.indexOf("0 ms");
    const pingAgeAt = html.indexOf("5m ago");
    const speedAt = html.indexOf("1.5 MB/s");
    const speedAgeAt = html.indexOf("2m ago");
    expect(pingAt).toBeGreaterThanOrEqual(0);
    expect(pingAgeAt).toBeGreaterThan(pingAt);
    expect(speedAt).toBeGreaterThan(pingAgeAt);
    expect(speedAgeAt).toBeGreaterThan(speedAt);
    for (const text of ["0 ms", "1.5 MB/s"]) {
      const wrapper = html.slice(0, html.indexOf(text)).split("<div").at(-1);
      expect(wrapper).toContain("flex-direction:column");
    }
  });

  it("stacks the metrics vertically and omits a missing one", () => {
    syncMinuteNow(Date.now());
    const profile = makeProfile("p1");
    seed({
      p1: {
        ping: 88,
        speed: null,
        pingMeasuredAt: Date.now(),
        speedMeasuredAt: null,
        pingRestored: false,
        speedRestored: false,
      },
    });

    const html = renderRow(profile);
    expect(html).toContain("flex-direction:column");
    expect(html).toContain("88 ms");
    expect(html).not.toContain("MB/s");
    // One metric, one age: no empty second line.
    expect(html.match(/>now</g)?.length).toBe(1);
  });

  it("offers the test log only when the ping's check is known", () => {
    syncMinuteNow(Date.now());
    const profile = makeProfile("p1");
    seed({
      p1: {
        ping: -1,
        speed: null,
        pingMeasuredAt: Date.now(),
        speedMeasuredAt: null,
        pingRestored: false,
        speedRestored: false,
      },
    });
    // A fresh failure without attribution must not guess a log, and it has
    // its own run's log anyway: no separate Real Ping lookup.
    const freshHtml = renderRow(profile);
    expect(freshHtml).not.toContain("Show latest error log");
    expect(freshHtml).not.toContain("Real Ping log");

    // A restored legacy failure has no run of its own; the independently
    // retained Real Ping log stays reachable through its own labeled lookup.
    seed({
      p1: {
        ping: -1,
        speed: null,
        pingMeasuredAt: Date.now(),
        speedMeasuredAt: null,
        pingRestored: true,
        speedRestored: false,
      },
    });
    const legacyHtml = renderRow(profile);
    expect(legacyHtml).not.toContain("Show latest error log");
    expect(legacyHtml).toContain("Real Ping log");

    seed({
      p1: {
        ping: -1,
        speed: null,
        pingMeasuredAt: Date.now(),
        speedMeasuredAt: null,
        pingRestored: false,
        speedRestored: false,
        pingKind: "realPing",
      },
    });
    const attributedHtml = renderRow(profile);
    expect(attributedHtml).toContain("Show latest error log");
    // An attributed failure opens its own log; no second, ambiguous action.
    expect(attributedHtml).not.toContain("Real Ping log");

    // A passing value has no log to open either way.
    seed({
      p1: {
        ping: 42,
        speed: null,
        pingMeasuredAt: Date.now(),
        speedMeasuredAt: null,
        pingRestored: true,
        speedRestored: false,
      },
    });
    const passingHtml = renderRow(profile);
    expect(passingHtml).not.toContain("Show latest error log");
    expect(passingHtml).not.toContain("Real Ping log");
  });
});
