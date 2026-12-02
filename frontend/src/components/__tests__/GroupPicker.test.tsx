import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { GroupPicker } from "../GroupPicker";

const groups = [
  { id: "g-main", name: "Main" },
  { id: "g-prov", name: "Provider" },
];

/** The hint line under the name field, as the picker renders it. */
function hintHtml(pending: string): string {
  const html = renderToStaticMarkup(
    <GroupPicker groups={groups} value={{ newName: pending }} onChange={() => {}} />,
  );
  return /<div class="hint"[^>]*>([\s\S]*?)<\/div>/.exec(html)?.[1] ?? "";
}

describe("GroupPicker", () => {
  it("says which existing group a matching name will use", () => {
    // Trimmed and case-insensitive: the match the backend's group creation makes.
    expect(hintHtml("  provider  ")).toBe("groups.picker.reuse");
    expect(hintHtml("PROVIDER")).toBe("groups.picker.reuse");
  });

  it("says a new name makes a new group, and asks for a name when there is none", () => {
    expect(hintHtml("Work")).toBe("groups.picker.willCreate");
    // U+FEFF is not Rust white space, so the backend makes a new group: say so.
    expect(hintHtml("\uFEFFProvider")).toBe("groups.picker.willCreate");
    expect(hintHtml("   ")).toBe("groups.picker.needName");
  });
});
