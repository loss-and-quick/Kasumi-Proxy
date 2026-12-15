import { create } from "zustand";
import type { SortMode } from "./types";

/**
 * How the Profiles screen is filtered and sorted. Kept outside the screen so
 * that a trip to another tab, which unmounts it, doesn't throw the view away.
 * Which half of the screen is showing: profiles of one ordinary group, or
 * the proxy groups. Switching halves keeps the ordinary group picked.
 */
export type ProfilesSection = "profiles" | "proxyGroups";

type ProfilesView = {
  /** An ordinary group id. */
  groupFilter: string;
  section: ProfilesSection;
  sort: SortMode;
  query: string;
  searchOpen: boolean;
  /** A profile id to scroll to and highlight when Profiles opens. */
  locateTargetId: string | null;
  setGroupFilter: (groupFilter: string) => void;
  setSection: (section: ProfilesSection) => void;
  setSort: (sort: SortMode) => void;
  setQuery: (query: string) => void;
  setSearchOpen: (searchOpen: boolean) => void;
  setFilters: (filters: { groupFilter?: string; query?: string }) => void;
  requestLocate: (id: string) => void;
  clearLocate: () => void;
};

export const useProfilesView = create<ProfilesView>()((set) => ({
  groupFilter: "all",
  sort: "name",
  query: "",
  searchOpen: false,
  locateTargetId: null,
  section: "profiles",
  // Picking an ordinary group always leaves the proxy-groups section.
  setGroupFilter: (groupFilter) => set({ groupFilter, section: "profiles" }),
  setSection: (section) => set({ section }),
  setSort: (sort) => set({ sort }),
  setQuery: (query) => set({ query }),
  setSearchOpen: (searchOpen) => set({ searchOpen }),
  setFilters: (filters) =>
    set((state) => ({
      ...state,
      ...filters,
      ...(filters.groupFilter !== undefined ? { section: "profiles" as const } : {}),
    })),
  requestLocate: (id) => set({ locateTargetId: id }),
  clearLocate: () => set({ locateTargetId: null }),
}));
