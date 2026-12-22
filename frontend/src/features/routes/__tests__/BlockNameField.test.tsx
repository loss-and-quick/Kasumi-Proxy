import { describe, expect, it, vi } from "vitest";
import { BlockNameField } from "../BlockNameField";

describe("BlockNameField", () => {
  it("invalidates an in-progress draft when the state revision changes", () => {
    const onRename = vi.fn();
    const props = {
      blockId: "b1",
      name: "original",
      revision: 4,
      locked: false,
      label: "Name",
      onRename,
    };
    const before = BlockNameField(props);
    const after = BlockNameField({ ...props, name: "beta", revision: 5 });
    // Field owns the draft. A changed key replaces it rather than submitting
    // alpha against the newer revision when beta arrives remotely.
    expect(after.key).not.toBe(before.key);
    before.props.onChange("alpha");
    expect(onRename).toHaveBeenCalledWith("b1", "alpha", 4);
    after.props.onChange("gamma");
    expect(onRename).toHaveBeenLastCalledWith("b1", "gamma", 5);
  });
});
