import { Children, isValidElement, type ReactElement, type ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { Segmented, Sheet } from "../../../components";
import type {
  CoreEngine,
  ProxyGroup_Serialize as ProxyGroup,
  Route,
  RouteTarget,
} from "../../../generated/bindings";
import type { RoutingRule } from "../../../lib/bridge";
import { DEFAULT_ROUTE_ID, newRoute } from "../../../lib/routes";
import { useAppStore } from "../../../store/useAppStore";
import { RoutesCard } from "../../routes/RoutesCard";
import { RoutingRuleSheet } from "../../settings/RoutingRuleSheet";
import { ProfilePickerList, ProfilePickerSheet, ProfilePickerTrigger } from "../ProfilePicker";

const routeEngines = vi.hoisted(() =>
  vi.fn((): { engines: Set<CoreEngine>; loading: boolean; failed: boolean } => ({
    engines: new Set(["xray"]),
    loading: false,
    failed: false,
  })),
);
vi.mock("../../../lib/route-engines", () => ({ useRouteEngines: routeEngines }));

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

const group: ProxyGroup = {
  id: "pg-group",
  name: "Group target",
  engine: "xray",
  origin: { kind: "user" },
  mode: "manual",
  membership: { kind: "explicit" },
  members: [],
};
const target: RouteTarget = { kind: "proxyGroup", id: group.id };
const singboxGroup: ProxyGroup = {
  ...group,
  id: "pg-singbox",
  name: "Sing-box target",
  engine: "sing-box",
};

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

type PickerElementProps = { children?: ReactNode; disabled?: boolean };

function elements(node: ReactNode): ReactElement<PickerElementProps>[] {
  const nodes = Children.toArray(node).filter(isValidElement<PickerElementProps>);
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

function pickGroup(ui: ReactNode) {
  const picker = props(ui, ProfilePickerSheet);
  expect(picker.target).toEqual({ kind: "active" });
  const list = props(
    tree(() => ProfilePickerSheet(picker), []),
    ProfilePickerList,
  );
  const row = elements(tree(() => ProfilePickerList(list), [])).find((node) =>
    node.key?.endsWith(`$${group.id}`),
  );
  const onClick = row && "onClick" in row.props ? row.props.onClick : undefined;
  if (typeof onClick !== "function") throw new Error("Missing proxy group option");
  onClick();
}

describe("proxy group route targets", () => {
  beforeEach(() => {
    routeEngines.mockClear();
    routeEngines.mockReturnValue({
      engines: new Set(["xray"]),
      loading: false,
      failed: false,
    });
    useAppStore.setState({ proxyGroups: [group] });
  });

  it("keeps Xray groups selectable for an Xray-scoped route when sing-box is active", () => {
    const profiles = [
      {
        protocol: "vless" as const,
        meta: { id: "p-xray", remarks: "Xray scope", groupId: "g-main" },
        endpoint: { address: "xray.example", port: 443 },
        uuid: "id",
      },
    ];
    const rootEngines = new Set(["xray" as const]);
    expect(rootEngines).toEqual(new Set(["xray"]));
    useAppStore.setState({ proxyGroups: [group, singboxGroup], profiles, groupRuntimes: {} });
    const list = tree(
      () =>
        ProfilePickerList({
          sections: [],
          choices: [],
          proxyGroups: [group, singboxGroup],
          rootEngines,
          tests: {},
          onPick: () => {},
        }),
      [],
    );
    const xrayRow = elements(list).find((node) => node.key?.endsWith(`$${group.id}`));
    const singboxRow = elements(list).find((node) => node.key?.endsWith(`$${singboxGroup.id}`));
    expect(xrayRow?.props.disabled).not.toBe(true);
    expect(singboxRow?.props.disabled).toBe(true);
  });

  it("checks a shared block against every route that uses it", () => {
    const profiles = [
      {
        protocol: "vless" as const,
        meta: { id: "p-xray", remarks: "Xray scope", groupId: "g-xray" },
        endpoint: { address: "xray.example", port: 443 },
        uuid: "x",
      },
      {
        protocol: "vless" as const,
        meta: { id: "p-sb", remarks: "Sing-box scope", groupId: "g-sb" },
        endpoint: { address: "sb.example", port: 443 },
        uuid: "s",
      },
    ];
    const routes = [
      { ...newRoute("scoped", "Scoped"), profiles: ["p-xray"] },
      { ...newRoute("singbox", "Sing-box"), profiles: ["p-sb"] },
    ];
    useAppStore.setState({
      profiles,
      proxyGroups: [group, singboxGroup],
      routes,
      coreResolutions: {
        "p-xray": { resolved: "xray", forced: null },
        "p-sb": { resolved: "sing-box", forced: null },
      },
    });
    const rule: RoutingRule = {
      id: "shared-rule",
      remarks: "Shared rule",
      enabled: true,
      domain: ["example.org"],
      target: { kind: "active" },
    };
    const slots: unknown[] = [];
    const render = () =>
      tree(
        () =>
          RoutingRuleSheet({
            open: true,
            rule,
            route: routes[0],
            routes,
            onSave: () => {},
            onClose: () => {},
            onDelete: () => {},
          }),
        slots,
      );
    props(render(), Segmented).onChange("profile");
    expect(routeEngines).toHaveBeenCalledWith(["scoped", "singbox"]);
    expect(props(render(), ProfilePickerSheet).rootEngines).toEqual(new Set(["xray"]));

    const invalidSlots: unknown[] = [];
    routeEngines.mockReturnValue({
      engines: new Set(["xray", "sing-box"]),
      loading: false,
      failed: false,
    });
    const invalidRender = () =>
      tree(
        () =>
          RoutingRuleSheet({
            open: true,
            rule: { ...rule, target },
            route: routes[0],
            routes,
            onSave: () => {},
            onClose: () => {},
            onDelete: () => {},
          }),
        invalidSlots,
      );
    const invalidHead = props(invalidRender(), Sheet).headRight;
    expect(isValidElement<{ disabled?: boolean }>(invalidHead) && invalidHead.props.disabled).toBe(
      true,
    );
  });

  it("saves a proxy group picked from the default routing rule target", () => {
    const rule: RoutingRule = {
      id: "rule",
      remarks: "Rule",
      enabled: true,
      domain: ["example.org"],
      target: { kind: "active" },
    };
    const save = vi.fn<(rule: RoutingRule) => void>();
    const slots: unknown[] = [];
    const render = () =>
      tree(
        () =>
          RoutingRuleSheet({
            open: true,
            rule,
            onSave: save,
            onClose: () => {},
            onDelete: () => {},
          }),
        slots,
      );
    props(render(), Segmented).onChange("profile");
    pickGroup(render());
    const head = props(render(), Sheet).headRight;
    if (!isValidElement<{ onClick: () => void }>(head)) throw new Error("Missing save button");
    head.props.onClick();
    expect(save).toHaveBeenCalledWith(expect.objectContaining({ target }));
  });

  it("saves a proxy group picked from the default route final target", () => {
    const seed = {
      ...newRoute(DEFAULT_ROUTE_ID, "Default"),
      finalTarget: { kind: "active" },
    } satisfies Route;
    const save = vi.fn(async (_route: Route) => {});
    useAppStore.setState({ routes: [seed], saveRoute: save });
    const slots: unknown[] = [];
    const render = () => tree(RoutesCard, slots);
    props(render(), ProfilePickerTrigger).onClick();
    pickGroup(render());
    expect(save).toHaveBeenCalledWith(expect.objectContaining({ finalTarget: target }));
  });
});
