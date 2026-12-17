import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { I18nProvider } from "../../../i18n";
import { PingActionsSheet } from "../PingActionsSheet";

function render(blockedReason?: string) {
  return renderToStaticMarkup(
    <I18nProvider>
      <PingActionsSheet
        open
        onClose={() => {}}
        onTestAll={() => {}}
        pinging={false}
        speedTesting={false}
        blockedReason={blockedReason}
      />
    </I18nProvider>,
  );
}

describe("PingActionsSheet", () => {
  it("keeps every test action enabled when the plan is current", () => {
    const html = render();
    expect((html.match(/disabled=""/g) ?? []).length).toBe(0);
  });

  it("blocks every test action and shows why when the plan is stale", () => {
    const html = render("Resolving members…");
    expect(html).toContain("Resolving members…");
    // tcp-ping, real-ping and speed-test, and nothing else, are disabled.
    expect((html.match(/disabled=""/g) ?? []).length).toBe(3);
  });
});
