import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { ReadinessReport } from "../../../generated/bindings";
import type { ServiceStatus } from "../../../lib/bridge";
import { EMPTY_SETTINGS } from "../../../store/defaults";
import { useAppStore } from "../../../store/useAppStore";
import Overview from "../Overview";

vi.mock("../../../store/useAppStore", async (importOriginal) => {
  const { useAppStore: store } =
    await importOriginal<typeof import("../../../store/useAppStore")>();
  return {
    useAppStore: Object.assign(
      <T,>(select: (state: ReturnType<typeof store.getState>) => T) => select(store.getState()),
      store,
    ),
  };
});

describe("Overview readiness issues for proxy groups", () => {
  const baseReport: ReadinessReport = {
    engine: "xray",
    ok: false,
    issues: [],
  };

  const stoppedService: ServiceStatus = {
    state: "stopped",
    activeId: null,
    activeTarget: null,
    groups: [],
    uploadBytes: 0,
    downloadBytes: 0,
    uptimeSec: 0,
    core: "Xray",
    engine: null,
    pendingRestart: false,
    latencyMs: null,
    tetherOffloadBypass: false,
  };

  it("renders GroupNotFound issue with translation", () => {
    const rep = {
      ...baseReport,
      issues: [{ kind: "groupNotFound" as const, id: "pg-missing" }],
    };
    useAppStore.setState({
      activeTarget: { kind: "proxyGroup", id: "pg-missing" },
      readinessReport: rep,
      service: stoppedService,
      settings: EMPTY_SETTINGS,
      proxyGroups: [],
      profiles: [],
    });

    const html = renderToStaticMarkup(
      <Overview onOpenLogs={() => {}} onNavigate={() => {}} onOpenBackup={() => {}} />,
    );
    expect(html).toContain("readiness.groupNotFound");
  });

  it("renders GroupEmpty issue with translation", () => {
    useAppStore.setState({
      activeTarget: { kind: "proxyGroup", id: "pg-empty" },
      readinessReport: {
        ...baseReport,
        issues: [{ kind: "groupEmpty", id: "pg-empty" }],
      },
      service: stoppedService,
      settings: EMPTY_SETTINGS,
      proxyGroups: [],
      profiles: [],
    });

    const html = renderToStaticMarkup(
      <Overview onOpenLogs={() => {}} onNavigate={() => {}} onOpenBackup={() => {}} />,
    );
    expect(html).toContain("readiness.groupEmpty");
  });

  it("renders GroupMemberUnavailable issue with translation", () => {
    useAppStore.setState({
      activeTarget: { kind: "proxyGroup", id: "pg-1" },
      readinessReport: {
        ...baseReport,
        issues: [{ kind: "groupMemberUnavailable", group_id: "pg-1", member_key: "m-deleted" }],
      },
      service: stoppedService,
      settings: EMPTY_SETTINGS,
      proxyGroups: [],
      profiles: [],
    });

    const html = renderToStaticMarkup(
      <Overview onOpenLogs={() => {}} onNavigate={() => {}} onOpenBackup={() => {}} />,
    );
    expect(html).toContain("readiness.groupMemberUnavailable");
  });

  it("renders GroupEngineMismatch issue with translation and cores", () => {
    useAppStore.setState({
      activeTarget: { kind: "proxyGroup", id: "pg-1" },
      readinessReport: {
        ...baseReport,
        issues: [
          {
            kind: "groupEngineMismatch",
            group_id: "pg-1",
            expected: "sing-box",
            actual: "xray",
          },
        ],
      },
      service: stoppedService,
      settings: EMPTY_SETTINGS,
      proxyGroups: [],
      profiles: [],
    });

    const html = renderToStaticMarkup(
      <Overview onOpenLogs={() => {}} onNavigate={() => {}} onOpenBackup={() => {}} />,
    );
    expect(html).toContain("readiness.groupEngineMismatch");
  });

  it("renders GroupSourceNotFound issue with translation", () => {
    useAppStore.setState({
      activeTarget: { kind: "proxyGroup", id: "pg-1" },
      readinessReport: {
        ...baseReport,
        issues: [
          {
            kind: "groupSourceNotFound",
            group_id: "pg-1",
            source_kind: "folder",
            source_id: "f-deleted",
          },
        ],
      },
      service: stoppedService,
      settings: EMPTY_SETTINGS,
      proxyGroups: [],
      profiles: [],
    });

    const html = renderToStaticMarkup(
      <Overview onOpenLogs={() => {}} onNavigate={() => {}} onOpenBackup={() => {}} />,
    );
    expect(html).toContain("readiness.groupSourceNotFound");
  });
});
