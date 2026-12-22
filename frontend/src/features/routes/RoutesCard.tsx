// ============================================================
// features/routes/RoutesCard.tsx
// The Rules mode of the Routing page: pick a route, see who it applies to and
// the blocks it runs top to bottom, then where everything else goes. Blocks
// are reordered by drag, switched off per route, and inserted at any point.
// ============================================================

import { closestCenter, DndContext, type DragEndEvent } from "@dnd-kit/core";
import { SortableContext, verticalListSortingStrategy } from "@dnd-kit/sortable";
import { lazy, Suspense, useState } from "react";
import {
  Btn,
  Card,
  Chip,
  Icon,
  IconBtn,
  ListRow,
  routeOrderKey,
  Sortable,
  Switch,
  useSortableSensors,
  useTransientOrder,
} from "../../components";
import type { RouteTarget } from "../../generated/bindings";
import { useFormatters, useT } from "../../i18n";
import {
  catchAllBlockIndex,
  isDefaultRoute,
  refEnabled,
  routeBlocks,
  routeEnabled,
  routeFinal,
  routesUsing,
} from "../../lib/routes";
import { useAppStore } from "../../store/useAppStore";
import { profileRefText, useProfileLabels } from "../profiles/labels";
import { proxyGroupIdFromTag } from "../proxy-groups/labels";
import { TargetPickerSheet } from "../proxy-groups/TargetPickerSheet";
import {
  routeName,
  routeTargetForRule,
  routeTargetLabel,
  scopeSummary,
  useTargetFallbackText,
} from "./labels";
import { useRoutesView } from "./viewState";

const RuleBlockSheet = lazy(() =>
  import("./RuleBlockSheet").then((module) => ({ default: module.RuleBlockSheet })),
);
const AddBlockSheet = lazy(() =>
  import("./AddBlockSheet").then((module) => ({ default: module.AddBlockSheet })),
);
const RouteSheet = lazy(() =>
  import("./RouteSheet").then((module) => ({ default: module.RouteSheet })),
);
const RouteShareSheet = lazy(() =>
  import("./RouteShareSheet").then((module) => ({ default: module.RouteShareSheet })),
);
const RouteGraphSheet = lazy(() =>
  import("./RouteGraphSheet").then((module) => ({ default: module.RouteGraphSheet })),
);

/** Read a pre-typed final outbound the way the backend's legacy decoding
 *  does, for display/picker seeding only; writes go through the typed
 *  intent. */
function routeTargetFromLegacy(tag: string): RouteTarget {
  const groupId = proxyGroupIdFromTag(tag);
  if (groupId) return { kind: "proxyGroup", id: groupId };
  switch (tag.trim()) {
    case "direct":
      return { kind: "direct" };
    case "block":
      return { kind: "block" };
    case "proxy":
    case "active":
    case "":
      return { kind: "active" };
    default:
      return { kind: "profile", id: tag.trim() };
  }
}

export function RoutesCard() {
  const t = useT();
  const formatters = useFormatters();
  const sensors = useSortableSensors();
  const routes = useAppStore((s) => s.routes);
  const ruleBlocks = useAppStore((s) => s.ruleBlocks);
  const catchAllRules = useAppStore((s) => s.catchAllRules);
  const profiles = useAppStore((s) => s.profiles);
  const labels = useProfileLabels();
  const groups = useAppStore((s) => s.groups);
  const editRoute = useAppStore((s) => s.editRoute);
  const setRouteFinalTarget = useAppStore((s) => s.setRouteFinalTarget);
  const proxyGroups = useAppStore((s) => s.proxyGroups) ?? [];
  const activeId = useAppStore((s) => s.activeId);
  const activeRouteId = useAppStore((s) =>
    activeId ? s.routeAssignments[activeId]?.routeId : undefined,
  );
  const selectedId = useRoutesView((s) => s.routeId);
  const setRouteId = useRoutesView((s) => s.setRouteId);
  const fallbackText = useTargetFallbackText();

  const [blockSheet, setBlockSheet] = useState<string | null>(null);
  const [addAt, setAddAt] = useState<number | null>(null);
  const [routeSheet, setRouteSheet] = useState<{ routeId: string | null } | null>(null);
  const [shareOpen, setShareOpen] = useState(false);
  const [graphOpen, setGraphOpen] = useState(false);
  const [pickingFinal, setPickingFinal] = useState(false);

  const route = routes.find((r) => r.id === selectedId) ?? routes.find(isDefaultRoute);
  // The pending order is scoped to the route it was dropped in, so switching
  // routes never shows (or saves) another route's order.
  const refs = route ? routeBlocks(route) : [];
  const order = useTransientOrder(refs, (ref) => ref.blockId, routeOrderKey(route?.id ?? ""));
  if (!route) return null;

  const active = profiles.find((p) => p.meta.id === activeId);
  const activeRoute = activeRouteId ? routes.find((r) => r.id === activeRouteId) : undefined;
  const { locked, items: orderedRefs } = order;
  // Reachability is read from the order on screen, so a row moved above the
  // catch-all is not still labelled unreachable.
  const deadFrom = catchAllBlockIndex({ ...route, blocks: [...orderedRefs] }, catchAllRules);
  const finalReachable = deadFrom < 0;
  const finalFallback = fallbackText(
    routeTargetForRule({ target: route.finalTarget, outboundTag: routeFinal(route) }, labels),
  );

  const onDragEnd = ({ active, over }: DragEndEvent) => {
    if (!over || active.id === over.id) return;
    // A drop while another write is on its way would be built from stale refs.
    if (locked) return;
    // Canonical indices: a second drop while one is pending is refused instead
    // of being compounded onto the relative reorder already on its way.
    const from = refs.findIndex((r) => r.blockId === active.id);
    const to = refs.findIndex((r) => r.blockId === over.id);
    if (from < 0 || to < 0) return;
    const fromId = refs[from].blockId;
    const toId = refs[to].blockId;
    order.move(from, to, () =>
      editRoute(route.id, (current) => {
        const blocks = [...routeBlocks(current)];
        const at = blocks.findIndex((r) => r.blockId === fromId);
        const dest = blocks.findIndex((r) => r.blockId === toId);
        if (at < 0 || dest < 0) return current;
        const [moved] = blocks.splice(at, 1);
        blocks.splice(dest, 0, moved);
        return { ...current, blocks };
      }),
    );
  };

  // The typed final target; the legacy string is only read when a route
  // predates the typed field (the backend materializes the typed form for
  // group targets, so a group final always arrives typed).
  const finalTarget: RouteTarget = route.finalTarget ?? routeTargetFromLegacy(routeFinal(route));
  const finalLabel = routeTargetLabel(finalTarget, t, labels, proxyGroups);
  const finalDeleted =
    (finalTarget.kind === "proxyGroup" && !proxyGroups.some((g) => g.id === finalTarget.id)) ||
    (finalTarget.kind === "profile" && !labels.has(finalTarget.id));

  const insertButton = (index: number) => (
    <button
      type="button"
      className="route-insert"
      title={t("routes.block.insertHere")}
      aria-label={t("routes.block.insertHere")}
      // The index means a place in the shown chain; while a drop is projected
      // it is not yet a canonical index.
      disabled={locked}
      onClick={() => setAddAt(index)}
    >
      <Icon name="add" />
    </button>
  );

  return (
    <Card style={{ padding: "4px 14px 14px", marginTop: 12 }}>
      <div className="routing-rules-head">
        <span className="sr-title">{t("routes.title")}</span>
        <span className="group-count">{formatters.formatNumber(routes.length)}</span>
        <IconBtn
          name="account_tree"
          sm
          title={t("routes.graph.open")}
          disabled={locked}
          onClick={() => setGraphOpen(true)}
        />
        <IconBtn
          name="swap_vert"
          sm
          title={t("routes.share.title")}
          disabled={locked}
          onClick={() => setShareOpen(true)}
        />
      </div>
      <div className="hint" style={{ margin: "0 0 10px" }}>
        {t("routes.hint")}
      </div>

      <div className="chip-scroller" role="tablist" aria-label={t("routes.title")}>
        {routes.map((r) => (
          <Chip key={r.id} active={r.id === route.id} onClick={() => setRouteId(r.id)}>
            {routeName(r, t)}
            {!routeEnabled(r) && <span className="route-chip-off">{t("routes.off")}</span>}
          </Chip>
        ))}
        <Chip icon="add" onClick={() => setRouteSheet({ routeId: null })}>
          {t("routes.new")}
        </Chip>
      </div>

      <div className="route-scope">
        <ListRow
          icon={isDefaultRoute(route) ? "public" : "folder"}
          title={t("routes.scope.title")}
          sub={
            <>
              {scopeSummary(route, t, formatters, groups, labels)}
              {!isDefaultRoute(route) && !routeEnabled(route) && (
                <div style={{ color: "var(--warn)", marginTop: 2 }}>{t("routes.offHint")}</div>
              )}
              {active && activeRoute?.id === route.id && (
                <div style={{ color: "var(--primary)", marginTop: 2 }}>
                  {t("routes.activeHere", {
                    name: profileRefText(labels, active.meta.id, active.meta.remarks),
                  })}
                </div>
              )}
            </>
          }
          disabled={locked}
          onClick={() => setRouteSheet({ routeId: route.id })}
          right={<Icon name="chevron_right" style={{ color: "var(--on-surface-faint)" }} />}
        />
      </div>

      <div className="route-chain">
        <div className="route-cap">
          <Icon name="south" />
          {t("routes.chain.start")}
        </div>
        {refs.length === 0 && <div className="route-empty">{t("routes.chain.empty")}</div>}
        <DndContext sensors={sensors} collisionDetection={closestCenter} onDragEnd={onDragEnd}>
          <SortableContext
            items={orderedRefs.map((r) => r.blockId)}
            strategy={verticalListSortingStrategy}
          >
            {orderedRefs.map((ref, index) => {
              const block = ruleBlocks.find((b) => b.id === ref.blockId);
              if (!block) return null;
              const shared = routesUsing(routes, block.id).filter((r) => r.id !== route.id);
              const dead = deadFrom >= 0 && index > deadFrom;
              const on = refEnabled(ref);
              return (
                <div key={ref.blockId} className={`route-step${on && !dead ? "" : " muted"}`}>
                  {index > 0 && insertButton(index)}
                  <Sortable id={ref.blockId} disabled={locked}>
                    {(bindings) => (
                      <ListRow
                        drag={{ bindings, label: t("routes.block.reorder") }}
                        icon="layers"
                        title={block.name}
                        sub={
                          <>
                            {t("routes.block.rules", { count: block.rules.length })}
                            {shared.length > 0 &&
                              ` · ${t("routes.block.alsoIn", {
                                routes: formatters.formatList(shared.map((r) => routeName(r, t))),
                              })}`}
                            {dead && on && (
                              <div style={{ color: "var(--on-surface-faint)", marginTop: 2 }}>
                                {t("routes.block.unreachable")}
                              </div>
                            )}
                            {index === deadFrom && (
                              <div style={{ color: "var(--warn)", marginTop: 2 }}>
                                {t("routes.block.catchAll")}
                              </div>
                            )}
                          </>
                        }
                        disabled={locked}
                        onClick={() => setBlockSheet(block.id)}
                        right={
                          <Switch
                            on={on}
                            disabled={locked}
                            onChange={(enabled) => {
                              if (locked) return;
                              order.run(() =>
                                editRoute(route.id, (current) => ({
                                  ...current,
                                  blocks: routeBlocks(current).map((r) =>
                                    r.blockId === ref.blockId ? { ...r, enabled } : r,
                                  ),
                                })),
                              );
                            }}
                            label={block.name}
                          />
                        }
                      />
                    )}
                  </Sortable>
                </div>
              );
            })}
          </SortableContext>
        </DndContext>
        {refs.length > 0 && insertButton(refs.length)}
        <div className={`route-final${finalReachable ? "" : " muted"}`}>
          <div className="route-final-label">
            <Icon name="alt_route" />
            <div>
              <div className="lr-title">{t("routes.final.title")}</div>
              {!finalReachable && <div className="lr-sub">{t("routes.final.unreachable")}</div>}
              {finalFallback && (
                <div className="lr-sub" style={{ color: "var(--warn)" }}>
                  {finalFallback}
                </div>
              )}
            </div>
          </div>
          <button
            type="button"
            className="select-trigger"
            aria-haspopup="dialog"
            aria-expanded={pickingFinal}
            disabled={locked}
            onClick={() => setPickingFinal(true)}
          >
            <span className="select-value picker-trigger-value">
              <span
                className="picker-trigger-name"
                dir="auto"
                style={finalDeleted ? { color: "var(--warn)" } : undefined}
              >
                {finalLabel}
              </span>
            </span>
            <Icon name="expand_more" className="select-arrow" />
          </button>
        </div>
      </div>

      <Btn
        variant="tonal"
        sm
        icon="add"
        disabled={locked}
        onClick={() => setAddAt(refs.length)}
        style={{ marginTop: 12 }}
      >
        {t("routes.block.add")}
      </Btn>

      <Suspense fallback={null}>
        {/* First: a block opened from the graph comes up over it. */}
        {graphOpen && (
          <RouteGraphSheet
            selectedId={route.id}
            onSelect={setRouteId}
            onOpenBlock={(id) => setBlockSheet(id)}
            onClose={() => setGraphOpen(false)}
          />
        )}
        {blockSheet && (
          <RuleBlockSheet
            blockId={blockSheet}
            routeId={route.id}
            onClose={() => setBlockSheet(null)}
            onForked={setBlockSheet}
          />
        )}
        {addAt !== null && (
          <AddBlockSheet
            routeId={route.id}
            index={addAt}
            onClose={() => setAddAt(null)}
            onCreated={(id) => {
              setAddAt(null);
              setBlockSheet(id);
            }}
          />
        )}
        {routeSheet && (
          <RouteSheet
            routeId={routeSheet.routeId}
            copyFrom={route}
            onClose={() => setRouteSheet(null)}
            onCreated={setRouteId}
          />
        )}
        {pickingFinal && (
          <TargetPickerSheet
            title={t("routes.final.title")}
            value={finalTarget}
            onPick={(target) => order.run(() => setRouteFinalTarget(route.id, target))}
            onClose={() => setPickingFinal(false)}
          />
        )}
        {shareOpen && (
          <RouteShareSheet
            route={route}
            onClose={() => setShareOpen(false)}
            onImported={setRouteId}
          />
        )}
      </Suspense>
    </Card>
  );
}
