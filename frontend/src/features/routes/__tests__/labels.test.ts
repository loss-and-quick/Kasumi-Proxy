import { beforeAll, describe, expect, it } from "vitest";
import type { ProxyGroup, Route } from "../../../generated/bindings";
import { type I18nFormatters, loadLocale, type Translate, translate } from "../../../i18n";
import type { ProfileLabels } from "../../profiles/labels";
import { outboundLabel, outboundParts, scopeSummary } from "../labels";

const mockFormatters: I18nFormatters = {
  formatDateTime: (val) => String(val),
  formatNumber: (val) => String(val),
  formatList: (items) => Array.from(items).join(", "),
};

describe("routes/labels.ts with typed targets and proxyGroups", () => {
  const tEn: Translate = (key, params) => translate("en", key, params);

  beforeAll(async () => {
    await loadLocale("en");
  });

  const emptyLabels: ProfileLabels = new Map();

  const testGroups: ProxyGroup[] = [
    {
      id: "pg-auto",
      name: "Auto Latency Group",
      engine: "sing-box",
      origin: { kind: "user" },
      mode: "autoLatency",
      membership: { kind: "explicit" },
      members: [],
      selectedMemberKey: null,
      singboxOptions: null,
    },
    {
      id: "pg-manual",
      name: "Manual Select Group",
      engine: "xray",
      origin: { kind: "user" },
      mode: "manual",
      membership: { kind: "explicit" },
      members: [],
      selectedMemberKey: "m1",
      singboxOptions: null,
    },
  ];

  describe("outboundParts and outboundLabel", () => {
    it("resolves typed proxyGroup target with group name and mode sub", () => {
      const parts = outboundParts(
        { kind: "proxyGroup", id: "pg-auto" },
        tEn,
        emptyLabels,
        testGroups,
      );
      expect(parts.title).toBe("Auto Latency Group");
      expect(parts.sub).toBe("Auto");

      const label = outboundLabel(
        { kind: "proxyGroup", id: "pg-auto" },
        tEn,
        emptyLabels,
        testGroups,
      );
      expect(label).toBe("Auto Latency Group");
    });

    it("resolves a manual group target with its name", () => {
      const parts = outboundParts(
        { kind: "proxyGroup", id: "pg-manual" },
        tEn,
        emptyLabels,
        testGroups,
      );
      expect(parts.title).toBe("Manual Select Group");
      expect(parts.sub).toBe("Manual");

      const label = outboundLabel(
        { kind: "proxyGroup", id: "pg-manual" },
        tEn,
        emptyLabels,
        testGroups,
      );
      expect(label).toBe("Manual Select Group");
    });

    it("renders deleted proxy when group does not exist", () => {
      const parts = outboundParts(
        { kind: "proxyGroup", id: "pg-deleted" },
        tEn,
        emptyLabels,
        testGroups,
      );
      expect(parts.title).toBe("Proxy");
      expect(parts.sub).toBe("Proxy group not found");

      const label = outboundLabel(
        { kind: "proxyGroup", id: "pg-deleted" },
        tEn,
        emptyLabels,
        testGroups,
      );
      expect(label).toBe("Proxy · Proxy group not found");
    });
  });

  describe("scopeSummary", () => {
    it("resolves group-scoped route to proxy group names instead of nobody", () => {
      const groupScopedRoute: Route = {
        id: "r-pg",
        name: "Route For Proxy Group",
        enabled: true,
        profiles: [],
        groups: [],
        proxyGroups: ["pg-auto", "pg-manual"],
        blocks: [],
        finalTarget: { kind: "active" },
      };

      const summary = scopeSummary(
        groupScopedRoute,
        tEn,
        mockFormatters,
        [],
        emptyLabels,
        testGroups,
      );
      expect(summary).toBe("Auto Latency Group, Manual Select Group");
      expect(summary).not.toBe("Nobody");
    });

    it("falls back to nobody when route has no profiles, folder groups, or proxy groups", () => {
      const emptyRoute: Route = {
        id: "r-empty",
        name: "Empty Route",
        enabled: true,
        profiles: [],
        groups: [],
        proxyGroups: [],
        blocks: [],
        finalTarget: { kind: "active" },
      };

      const summary = scopeSummary(emptyRoute, tEn, mockFormatters, [], emptyLabels, testGroups);
      expect(summary).toBe("Nobody yet — pick groups or profiles");
    });
  });
});
