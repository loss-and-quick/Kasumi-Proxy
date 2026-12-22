import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { Profile } from "../../../generated/bindings";
import { I18nProvider } from "../../../i18n";
import { emptyProfile } from "../../../lib/profile-utils";
import { TestLogSheet } from "../TestLogSheet";

vi.mock("../../../store/useAppStore", () => {
  const state = {
    pinging: new Set<string>(),
    speedTesting: new Set<string>(),
    testResults: { p1: { pingKind: "tcpPing", ping: -1 } },
    notify: () => {},
    testProfile: async () => {},
  };
  const useAppStore = (selector: (s: typeof state) => unknown) => selector(state);
  return { useAppStore };
});

const profile: Profile = (() => {
  const p = emptyProfile("vless");
  return { ...p, meta: { ...p.meta, id: "p1", remarks: "Node" } };
})();

function render(showRerun?: boolean, kind: "tcpPing" | "realPing" = "realPing") {
  return renderToStaticMarkup(
    <I18nProvider>
      <TestLogSheet
        profile={profile}
        kind={kind}
        onClose={() => {}}
        {...(showRerun === undefined ? {} : { showRerun })}
      />
    </I18nProvider>,
  );
}

describe("TestLogSheet", () => {
  it("offers a rerun by default", () => {
    expect(render()).toContain("Re-run check");
  });

  it("explains a TCP failure instead of opening an unrelated core log", () => {
    const html = render(undefined, "tcpPing");
    expect(html).toContain("TCP check failed");
    expect(html).not.toContain("Re-run check");
    expect(html).not.toContain("hasn&#x27;t run yet");
  });

  it("omits the rerun in a group context, keeping copy", () => {
    const html = render(false);
    expect(html).not.toContain("Re-run check");
    expect(html).toContain("Copy");
  });
});
