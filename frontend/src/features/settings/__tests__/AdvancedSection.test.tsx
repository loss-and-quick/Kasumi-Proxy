import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { AdvancedSettings } from "../../../lib/bridge";
import { EMPTY_SETTINGS } from "../../../store/defaults";
import { AdvancedSection } from "../sections/AdvancedSection";

describe("AdvancedSection", () => {
  it("renders proxy group member limit and probe interval settings", () => {
    const settings: AdvancedSettings = {
      ...EMPTY_SETTINGS,
      groupMemberLimit: 128,
      groupProbeIntervalSecs: 180,
    };

    const html = renderToStaticMarkup(<AdvancedSection settings={settings} set={() => {}} />);

    expect(html).toContain("settings.proxyGroups");
    expect(html).toContain("settings.groupMemberLimit");
    expect(html).toContain("settings.groupMemberLimitSub");
    expect(html).toContain("128");
    expect(html).toContain("settings.groupProbeInterval");
    expect(html).toContain("settings.groupProbeIntervalSub");
    expect(html).toContain("settings.groupProbeInterval.30s");
    expect(html).toContain("settings.groupProbeInterval.1m");
    expect(html).toContain("settings.groupProbeInterval.3m");
    expect(html).toContain("settings.groupProbeInterval.5m");
    expect(html).toContain("settings.groupProbeInterval.10m");
  });

  it("shows custom probe interval input when custom interval is selected and caps above 86400", () => {
    const settings: AdvancedSettings = {
      ...EMPTY_SETTINGS,
      groupProbeIntervalSecs: 100_000,
    };

    const html = renderToStaticMarkup(<AdvancedSection settings={settings} set={() => {}} />);

    // Display is capped at 86400
    expect(html).toContain("86400");
  });

  it("displays the normalized member limit for a saved value of zero", () => {
    const settings = { ...EMPTY_SETTINGS, groupMemberLimit: 0 };
    const html = renderToStaticMarkup(<AdvancedSection settings={settings} set={() => {}} />);
    expect(html).toMatch(/<input[^>]*value="2"/);
  });
});
