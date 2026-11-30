import { Children, isValidElement, type ReactElement, type ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { Btn, Segmented } from "../../../components";
import type { Route, RouteTarget } from "../../../generated/bindings";
import { newRoute } from "../../../lib/routes";
import { useAppStore } from "../../../store/useAppStore";
import { RouteSheet } from "../RouteSheet";

const hooks = vi.hoisted(() => ({ slots: [] as unknown[], index: 0 }));
vi.mock("react", async (importOriginal) => ({
  ...(await importOriginal<typeof import("react")>()),
  useState<T>(initial: T | (() => T)) {
    const index = hooks.index++;
    const slots = hooks.slots;
    if (!(index in slots))
      slots[index] = typeof initial === "function" ? (initial as () => T)() : initial;
    return [
      slots[index],
      (next: T | ((previous: T) => T)) => {
        slots[index] =
          typeof next === "function" ? (next as (previous: T) => T)(slots[index] as T) : next;
      },
    ];
  },
}));

vi.mock("../../../store/useAppStore", async (importOriginal) => {
  const { useAppStore: store } =
    await importOriginal<typeof import("../../../store/useAppStore")>();
  return {
    useAppStore: Object.assign(
      <T,>(select: (state: ReturnType<typeof store.getState>) => T) => select(store.getState()),
      store,
    ),
  };
});

function tree(render: () => ReactNode, slots: unknown[]): ReactNode {
  let rendered: ReactNode;
  function Capture() {
    rendered = render();
    return null;
  }
  hooks.slots = slots;
  hooks.index = 0;
  renderToStaticMarkup(<Capture />);
  return rendered;
}

function elements(node: ReactNode): ReactElement<{ children?: ReactNode }>[] {
  const nodes = Children.toArray(node).filter(isValidElement<{ children?: ReactNode }>);
  return nodes.flatMap((node) => [node, ...elements(node.props.children)]);
}

function props<C extends (props: never) => ReactNode>(
  node: ReactNode,
  component: C,
): Parameters<C>[0] {
  const value = elements(node).find((element) => Object.is(element.type, component));
  if (!value) throw new Error(`Missing ${component.name}`);
  return value.props as Parameters<C>[0];
}

describe("RouteSheet", () => {
  beforeEach(() => {
    useAppStore.setState({ groups: [], profiles: [], proxyGroups: [] });
  });

  it.each<RouteTarget>([
    { kind: "direct" },
    { kind: "block" },
    { kind: "profile", id: "profile-local" },
    { kind: "proxyGroup", id: "group-local" },
  ])("copies a $kind final target", async (finalTarget) => {
    const copyFrom: Route = {
      ...newRoute("source", "Source"),
      blocks: [{ blockId: "shared", enabled: true }],
      finalTarget,
    };
    const addRoute = vi.fn(async (_name: string, _init?: Partial<Route>) => "copied");
    useAppStore.setState({ routes: [copyFrom], addRoute });
    const slots: unknown[] = [];
    const render = () =>
      tree(
        () =>
          RouteSheet({
            routeId: null,
            copyFrom,
            onClose: () => {},
            onCreated: () => {},
          }),
        slots,
      );

    props(render(), Segmented).onChange("copy");
    const create = props(render(), Btn);
    if (!create.onClick) throw new Error("Missing create action");
    await Promise.resolve(create.onClick());

    expect(addRoute).toHaveBeenCalledWith(expect.any(String), {
      groups: [],
      profiles: [],
      proxyGroups: [],
      blocks: [{ blockId: "shared", enabled: true }],
      finalTarget,
    });
  });
});
