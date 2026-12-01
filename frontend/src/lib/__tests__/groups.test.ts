import { describe, expect, it } from "vitest";
import { groupChoiceReady, hostOf } from "../groups";

describe("groups", () => {
  it("defaults a subscription's name to its host", () => {
    expect(hostOf(" https://sub.example.com/x?token=1 ")).toBe("sub.example.com");
    expect(hostOf("not a url")).toBe("not a url");
  });

  it("needs a name, typed or suggested, for a new group", () => {
    expect(groupChoiceReady({ id: "g-main" })).toBe(true);
    expect(groupChoiceReady({ newName: "  " })).toBe(false);
    expect(groupChoiceReady({ newName: "" }, "example.com")).toBe(true);
  });
});
