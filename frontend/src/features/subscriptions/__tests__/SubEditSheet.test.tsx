import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { ProviderSetting } from "../SubEditSheet";

describe("ProviderSetting", () => {
  it("disables its action button when disabled is true", () => {
    const enabledHtml = renderToStaticMarkup(
      <ProviderSetting
        icon="data_object"
        title="Provider configs"
        action="Stop using"
        onAction={() => {}}
      />,
    );
    expect(enabledHtml).not.toContain("disabled");

    const disabledHtml = renderToStaticMarkup(
      <ProviderSetting
        icon="data_object"
        title="Provider configs"
        action="Stop using"
        disabled
        onAction={() => {}}
      />,
    );
    expect(disabledHtml).toContain("disabled");
  });
});
