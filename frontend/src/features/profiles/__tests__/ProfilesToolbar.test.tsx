import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { I18nProvider } from "../../../i18n";
import { ProfilesToolbar } from "../ProfilesToolbar";

function renderToolbar(proxyGroupsActive: boolean, sectionDisabled = false) {
  return renderToStaticMarkup(
    <I18nProvider>
      <ProfilesToolbar
        profileCount={3}
        groupCount={2}
        searchOpen={false}
        query=""
        setQuery={() => {}}
        onToggleSearch={() => {}}
        onOpenPingSheet={() => {}}
        bulkMode={false}
        onToggleBulk={() => {}}
        onOpenAdd={() => {}}
        onManageGroups={() => {}}
        proxyGroupsActive={proxyGroupsActive}
        onSelectProxyGroups={() => {}}
        sectionDisabled={sectionDisabled}
        groupFilter="g-1"
        setGroupFilter={() => {}}
        groups={[
          { id: "g-1", name: "Default" },
          { id: "g-2", name: "Backup" },
        ]}
        sort="name"
        setSort={() => {}}
        selectedCount={0}
        visibleCount={0}
        allVisibleSelected={false}
        onSelectAll={() => {}}
        moveGroup={{ id: "g-1" }}
        setMoveGroup={() => {}}
        onBulkPing={() => {}}
        onBulkShare={() => {}}
        onBulkMove={() => {}}
        onBulkDelete={() => {}}
        onBulkDedup={() => {}}
      />
    </I18nProvider>,
  );
}

/** The search icon is a button; the collapsed search field is an input with the
 *  same accessible label, so assertions must name the element, not the label. */
function buttonNamed(html: string, name: string): boolean {
  return new RegExp(`<button\\b[^>]*aria-label="${name}"`).test(html);
}

describe("ProfilesToolbar group navigation", () => {
  it("has no All chip and no standalone proxy-groups button in the header", () => {
    const html = renderToolbar(false);
    expect(html).not.toContain(">All<");
    // The old header hub button carried the title as its aria-label; the
    // section chip is a labelled button with the name as its text instead.
    expect(html).not.toContain('aria-label="Proxy groups"');
    expect(html).toContain("Proxy groups");
    expect(html).toContain("Default");
    expect(html).toContain("Backup");
  });

  it("marks the proxy-groups chip pressed only in its section, and + adds a profile otherwise", () => {
    const inProfiles = renderToolbar(false);
    expect(inProfiles).toContain('aria-label="New"');
    expect(inProfiles).not.toContain('aria-label="New proxy group"');
    // Ordinary group chip is the pressed one.
    expect(inProfiles).toContain('aria-pressed="true"');
    // Profile controls are present in the profiles half.
    expect(buttonNamed(inProfiles, "Search")).toBe(true);
    expect(inProfiles).toContain('aria-label="Ping all"');
    expect(inProfiles).toContain('aria-label="Bulk"');

    const inProxyGroups = renderToolbar(true);
    expect(inProxyGroups).toContain('aria-label="New proxy group"');
    expect(inProxyGroups).not.toContain('aria-label="New"');
    expect(inProxyGroups).toContain('aria-pressed="true"');
    // Search and the name/ping sort are shared with the proxy-groups list.
    expect(buttonNamed(inProxyGroups, "Search")).toBe(true);
    expect(inProxyGroups).toContain("Search group names");
    expect(inProxyGroups).toContain(">Name<");
    expect(inProxyGroups).toContain(">Ping<");
    // Profile-only actions stay out: they would act on the ordinary group
    // picked underneath the proxy-groups section.
    expect(inProxyGroups).not.toContain('aria-label="Ping all"');
    expect(inProxyGroups).not.toContain('aria-label="Bulk"');
  });

  it("really disables the section chips while a sheet covers the toolbar", () => {
    const enabled = renderToolbar(false, false);
    expect(enabled).not.toContain("disabled");

    const disabled = renderToolbar(false, true);
    // Proxy-groups chip plus both group chips carry the attribute, and a
    // disabled button leaves the tab order — unlike aria-only dimming.
    expect(disabled.match(/disabled=""/g) ?? []).toHaveLength(3);
    expect(disabled).toContain("Proxy groups");
  });
});
