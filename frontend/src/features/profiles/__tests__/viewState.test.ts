import { beforeEach, describe, expect, it } from "vitest";
import { useProfilesView } from "../viewState";

beforeEach(() => {
  useProfilesView.setState({ groupFilter: "g-1", section: "profiles" });
});

describe("useProfilesView section", () => {
  it("keeps the picked ordinary group when entering the proxy-groups section", () => {
    useProfilesView.getState().setSection("proxyGroups");
    const state = useProfilesView.getState();
    expect(state.section).toBe("proxyGroups");
    expect(state.groupFilter).toBe("g-1");
  });

  it("returns to the profiles section when an ordinary group is picked", () => {
    useProfilesView.getState().setSection("proxyGroups");
    useProfilesView.getState().setGroupFilter("g-2");
    const state = useProfilesView.getState();
    expect(state.section).toBe("profiles");
    expect(state.groupFilter).toBe("g-2");
  });

  it("returns to the profiles section when filters are set with a group", () => {
    useProfilesView.getState().setSection("proxyGroups");
    useProfilesView.getState().setFilters({ groupFilter: "g-2" });
    expect(useProfilesView.getState().section).toBe("profiles");
  });
});
