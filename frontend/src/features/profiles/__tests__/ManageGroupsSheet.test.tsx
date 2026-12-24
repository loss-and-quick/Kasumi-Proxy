import type { ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { Group } from "../../../generated/bindings";
import { resolveRuleMove } from "../../routes/ruleMove";
import { ManageGroupsSheet } from "../ManageGroupsSheet";

const harness = vi.hoisted(() => ({
  state: {
    groups: [] as Group[],
    subscriptions: [],
    profiles: [],
    activeId: null,
    stateRevision: 7,
    addGroup: vi.fn(),
    renameGroup: vi.fn(),
    removeGroup: vi.fn(),
    moveGroup: vi.fn<() => Promise<void>>(),
    reorderGroups: vi.fn(),
  },
  refs: [] as { current: unknown }[],
  refIndex: 0,
  dnd: null as {
    onDragStart: () => void;
    onDragCancel: () => void;
    onDragEnd: (event: { active: { id: string }; over: { id: string } | null }) => void;
  } | null,
  sortableIds: [] as string[],
}));

vi.mock("react", async () => ({
  ...(await vi.importActual<typeof import("react")>("react")),
  useRef: (initial: unknown) => {
    const index = harness.refIndex++;
    harness.refs[index] ??= { current: initial };
    return harness.refs[index];
  },
}));

vi.mock("../../../store/useAppStore", () => ({
  useAppStore: (selector: (state: typeof harness.state) => unknown) => selector(harness.state),
}));

vi.mock("../../../i18n", () => ({
  useT: () => (key: string) => key,
  useFormatters: () => ({ formatList: (values: string[]) => values.join(", ") }),
}));

vi.mock("@dnd-kit/core", () => ({
  closestCenter: vi.fn(),
  DndContext: (props: NonNullable<typeof harness.dnd> & { children: ReactNode }) => {
    harness.dnd = props;
    return props.children;
  },
}));

vi.mock("@dnd-kit/sortable", () => ({
  verticalListSortingStrategy: vi.fn(),
  SortableContext: ({ items, children }: { items: string[]; children: ReactNode }) => {
    harness.sortableIds = items;
    return children;
  },
}));

vi.mock("../../../components", async () => ({
  ...(await vi.importActual<typeof import("../../../components/transient-order")>(
    "../../../components/transient-order",
  )),
  useSortableSensors: () => [],
  Icon: () => null,
  IconBtn: () => null,
  Sheet: ({ children }: { children: ReactNode }) => children,
  Sortable: ({ children }: { children: (bindings: undefined) => ReactNode }) => children(undefined),
}));

vi.mock("../DeleteGroupDialog", () => ({ DeleteGroupDialog: () => null }));

function render() {
  harness.refIndex = 0;
  return renderToStaticMarkup(<ManageGroupsSheet open onClose={() => {}} />);
}

function drag() {
  if (!harness.dnd) throw new Error("expected drag context");
  return harness.dnd;
}

function drop(active: string, over: string | null) {
  drag().onDragEnd({ active: { id: active }, over: over === null ? null : { id: over } });
}

beforeEach(() => {
  vi.clearAllMocks();
  harness.refs = [];
  harness.dnd = null;
  harness.state.groups = ["g-main", "a", "b", "c"].map((id) => ({ id, name: id }));
  harness.state.stateRevision = 7;
  harness.state.moveGroup.mockResolvedValue(undefined);
});

describe("conditional folder dragging", () => {
  it("uses the shared ordered-id resolver's placement and captured revision", async () => {
    render();
    drag().onDragStart();
    drop("c", "a");
    const ids = ["a", "b", "c"];
    const move = resolveRuleMove({ ids, revision: 7 }, { ids, revision: 7 }, "c", "a");
    expect(harness.state.moveGroup).toHaveBeenCalledWith("c", move?.placement, 7);
    expect(harness.state.reorderGroups).not.toHaveBeenCalled();
    await Promise.resolve();
  });

  it("captures the displayed snapshot rather than a newer store revision not yet rendered", async () => {
    render();
    harness.state.stateRevision = 8;
    drag().onDragStart();
    drop("c", "a");
    expect(harness.state.moveGroup).toHaveBeenCalledExactlyOnceWith(
      "c",
      { kind: "before", id: "a" },
      7,
    );
    await Promise.resolve();
  });

  it("projects immediately, blocks a second gesture and unlocks after acknowledgement", async () => {
    let release!: () => void;
    const pending = new Promise<void>((resolve) => {
      release = resolve;
    });
    harness.state.moveGroup.mockReturnValue(pending);
    render();
    drag().onDragStart();
    drop("a", "c");
    render();
    expect(harness.sortableIds).toEqual(["b", "c", "a"]);
    expect(harness.state.moveGroup).toHaveBeenCalledExactlyOnceWith("a", { kind: "append" }, 7);
    drag().onDragStart();
    drop("b", "c");
    expect(harness.state.moveGroup).toHaveBeenCalledTimes(1);
    release();
    await pending;
    render();
    expect(harness.sortableIds).toEqual(["a", "b", "c"]);
  });

  it.each(["revision", "order", "membership"])("cancels %s drift midgesture", (change) => {
    render();
    drag().onDragStart();
    if (change === "revision") harness.state.stateRevision = 8;
    if (change === "order") harness.state.groups.reverse();
    if (change === "membership") harness.state.groups.pop();
    render();
    drop("a", "b");
    expect(harness.state.moveGroup).not.toHaveBeenCalled();
  });

  it("clears a cancelled or missing-target gesture", () => {
    render();
    drag().onDragStart();
    drag().onDragCancel();
    drop("a", "b");
    drag().onDragStart();
    drop("a", null);
    drop("a", "b");
    expect(harness.state.moveGroup).not.toHaveBeenCalled();
  });

  it("pins the main row outside sorting and resolves legacy off-first snapshots on movable ids", async () => {
    harness.state.groups = ["a", "g-main", "b", "c"].map((id) => ({ id, name: id }));
    const html = render();
    expect(html.indexOf('class="lr-title">g-main')).toBeLessThan(
      html.indexOf('class="lr-title">a'),
    );
    expect(harness.sortableIds).toEqual(["a", "b", "c"]);
    for (const [active, over] of [
      ["g-main", "a"],
      ["a", "g-main"],
    ]) {
      drag().onDragStart();
      drop(active, over);
    }
    expect(harness.state.moveGroup).not.toHaveBeenCalled();
    drag().onDragStart();
    drop("c", "a");
    expect(harness.state.moveGroup).toHaveBeenCalledExactlyOnceWith(
      "c",
      { kind: "before", id: "a" },
      7,
    );
    await Promise.resolve();
  });
});
