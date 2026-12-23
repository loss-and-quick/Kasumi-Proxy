// ============================================================
// features/routes/RoutesCard.tsx
// The Rules mode of the Routing page: pick a route, see who it applies to and
// the blocks it runs top to bottom, then where everything else goes. Blocks
// are reordered by drag, switched off per route, and inserted at any point.
// ============================================================

import { closestCenter, DndContext, type DragEndEvent } from "@dnd-kit/core";
import { SortableContext, verticalListSortingStrategy } from "@dnd-kit/sortable";
import { lazy, Suspense, useLayoutEffect, useRef, useState } from "react";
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
import type { BlockPlacement, RouteTarget } from "../../generated/bindings";
import { useFormatters, useT } from "../../i18n";
import {
  blockPlacement,
  catchAllBlockIndex,
  isDefaultRoute,
  placementAt,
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
import { resolveRuleMove } from "./ruleMove";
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
  const placeRouteBlock = useAppStore((s) => s.placeRouteBlock);
  const setRouteBlockEnabled = useAppStore((s) => s.setRouteBlockEnabled);
  // The revision this card was rendered from: chain writes are conditional on it.
  const stateRevision = useAppStore((s) => s.stateRevision);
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
  const [addAt, setAddAt] = useState<{
    routeId: string;
    placement: BlockPlacement;
    revision: number;
  } | null>(null);
  const [routeSheet, setRouteSheet] = useState<{ routeId: string | null } | null>(null);
  const [shareOpen, setShareOpen] = useState(false);
  const [graphOpen, setGraphOpen] = useState(false);
  const [pickingFinal, setPickingFinal] = useState<{
    routeId: string;
    revision: number;
    target: RouteTarget;
  } | null>(null);
  const addAtRef = useRef(addAt);
  useLayoutEffect(() => {
    addAtRef.current = addAt;
  });

  const route = routes.find((r) => r.id === selectedId) ?? routes.find(isDefaultRoute);
  // The pending order is scoped to the route it was dropped in, so switching
  // routes never shows (or saves) another route's order.
  const refs = route ? routeBlocks(route) : [];
  const order = useTransientOrder(refs, (ref) => ref.blockId, routeOrderKey(route?.id ?? ""));
  // The order and revision a drag started against: a chain that changed
  // mid-drag is cancelled, never reinterpreted against another order.
  const dragBase = useRef<{ ids: string[]; revision: number } | null>(null);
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

  const onDragStart = () => {
    dragBase.current = { ids: refs.map((r) => r.blockId), revision: stateRevision };
  };
  const onDragEnd = ({ active, over }: DragEndEvent) => {
    const base = dragBase.current;
    dragBase.current = null;
    if (!over || active.id === over.id || locked || !base) return;
    const move = resolveRuleMove(
      base,
      { ids: refs.map((r) => r.blockId), revision: stateRevision },
      String(active.id),
      String(over.id),
    );
    if (!move) return;
    // The same id-addressed, revision-guarded write as a single-chain move:
    // the whole route is never shipped back from a captured snapshot.
    order.move(move.from, move.to, () =>
      placeRouteBlock(route.id, String(active.id), blockPlacement(move.placement), base.revision),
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
      // The place is fixed to the block now at that index: a chain that moves
      // before the sheet saves is the backend's missing-anchor error, never a
      // silent append. While a drop is projected the index is not canonical yet.
      disabled={locked}
      onClick={() =>
        setAddAt({
          routeId: route.id,
          placement: placementAt(
            refs.map((r) => r.blockId),
            index,
          ),
          revision: stateRevision,
        })
      }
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
        <DndContext
          sensors={sensors}
          collisionDetection={closestCenter}
          onDragStart={onDragStart}
          onDragEnd={onDragEnd}
        >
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
                                setRouteBlockEnabled(route.id, ref.blockId, enabled, stateRevision),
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
            aria-expanded={pickingFinal !== null}
            disabled={locked}
            onClick={() =>
              setPickingFinal({ routeId: route.id, revision: stateRevision, target: finalTarget })
            }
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
        onClick={() =>
          setAddAt({ routeId: route.id, placement: { kind: "end" }, revision: stateRevision })
        }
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
            key={blockSheet}
            blockId={blockSheet}
            routeId={route.id}
            onClose={() => setBlockSheet(null)}
            onForked={setBlockSheet}
          />
        )}
        {addAt !== null && (
          <AddBlockSheet
            routeId={addAt.routeId}
            placement={addAt.placement}
            revision={addAt.revision}
            onClose={() => setAddAt((cur) => (cur === addAt ? null : cur))}
            onCreated={(id) => {
              // Bind the delayed completion to the opening that started it:
              // a stale insertion must not clear (or navigate away from) a
              // replacement add-block sheet opened meanwhile.
              if (addAtRef.current === addAt) {
                setAddAt(null);
                setBlockSheet(id);
              }
            }}
          />
        )}
        {routeSheet && (
          <RouteSheet
            key={routeSheet.routeId ?? "create"}
            routeId={routeSheet.routeId}
            copyFrom={route}
            onClose={() => setRouteSheet(null)}
            onCreated={setRouteId}
          />
        )}
        {pickingFinal !== null && (
          <TargetPickerSheet
            title={t("routes.final.title")}
            value={pickingFinal.target}
            closeOnPick={false}
            disabled={order.locked}
            onPick={(target) => {
              const started = pickingFinal;
              order.run(async () => {
                await setRouteFinalTarget(started.routeId, target, started.revision);
                // Close only the picker that started the write; a picker
                // opened meanwhile for another route stays open.
                setPickingFinal((cur) => (cur === started ? null : cur));
              });
            }}
            onClose={() => setPickingFinal(null)}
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
