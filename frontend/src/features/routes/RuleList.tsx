// ============================================================
// features/routes/RuleList.tsx
// The rules of one block: drag to reorder, a switch per rule, tap to edit,
// and the quick-add chips for common rules.
// ============================================================

import { closestCenter, DndContext, type DragEndEvent } from "@dnd-kit/core";
import { SortableContext, verticalListSortingStrategy } from "@dnd-kit/sortable";
import {
  Btn,
  Chip,
  ListRow,
  ruleOrderKey,
  Sortable,
  Switch,
  useSortableSensors,
  useTransientOrder,
} from "../../components";
import type { RoutingRule } from "../../generated/bindings";
import { useFormatters, useT } from "../../i18n";
import { catchAllRedundantOnScreen, type RuleBlock } from "../../lib/routes";
import { useAppStore } from "../../store/useAppStore";
import { useProfileLabels } from "../profiles/labels";
import { activeEngine as resolveActiveEngine } from "../proxy-groups/labels";
import { ruleIcon, ruleSummary } from "../settings/helpers";
import { makeQuickRule, QUICK_RULES } from "../settings/rule-presets";
import { routeTargetForRule, routeTargetLabel, useTargetFallbackText } from "./labels";

export function RuleList({
  block,
  onEditRule,
  onAddRule,
}: {
  block: RuleBlock;
  onEditRule: (rule: RoutingRule) => void;
  onAddRule: () => void;
}) {
  const t = useT();
  const formatters = useFormatters();
  const sensors = useSortableSensors();
  const addRoutingRule = useAppStore((s) => s.addRoutingRule);
  const updateRoutingRule = useAppStore((s) => s.updateRoutingRule);
  const reorderRoutingRules = useAppStore((s) => s.reorderRoutingRules);
  const rules = block.rules;
  const labels = useProfileLabels();
  const proxyGroups = useAppStore((s) => s.proxyGroups) ?? [];
  // A typed target names its destination unambiguously (a profile id can
  // collide with the legacy group: encoding); the string field is only the
  // fallback for rules saved before typed targets existed.
  const targetForRule = (rule: RoutingRule) => routeTargetForRule(rule, labels);
  const nameForRule = (rule: RoutingRule): string =>
    routeTargetLabel(targetForRule(rule), t, labels, proxyGroups);
  const fallbackText = useTargetFallbackText();
  const activeId = useAppStore((s) => s.activeId);
  const activeTarget = useAppStore((s) => s.activeTarget);
  const resolutions = useAppStore((s) => s.coreResolutions);
  const serviceEngine = useAppStore((s) => s.service.engine);
  const activeEngine = resolveActiveEngine({
    activeId,
    activeTarget,
    proxyGroups,
    resolutions,
    serviceEngine,
  });
  const groupEngineMismatchText = (rule: RoutingRule): string | null => {
    if (rule.target?.kind !== "proxyGroup") return null;
    const groupId = rule.target.id;
    const group = proxyGroups.find((g) => g.id === groupId);
    if (!group || !activeEngine || group.engine === activeEngine) return null;
    return t("proxyGroups.picker.engineMismatch");
  };
  // Scoped to the block: switching blocks never shows another block's order.
  const order = useTransientOrder(rules, (rule) => rule.id, ruleOrderKey(block.id));
  const { locked, reorderBlocked, items: orderedRules } = order;
  const onDragEnd = ({ active, over }: DragEndEvent) => {
    if (reorderBlocked || !over || active.id === over.id) return;
    // Canonical indices: a reorder is relative, and a second drop while one is
    // pending is refused instead of being compounded onto it.
    const from = rules.findIndex((r) => r.id === active.id);
    const to = rules.findIndex((r) => r.id === over.id);
    if (from !== -1 && to !== -1)
      order.move(from, to, () => reorderRoutingRules(block.id, from, to));
  };
  const catchAllIds = useAppStore((s) => s.catchAllRules[block.id]);
  // Markers are read from the order on screen, not the canonical one.
  const catchAllIndex = orderedRules.findIndex((r) => catchAllIds?.includes(r.id) ?? false);
  const savedCatchAllRedundant = useAppStore((s) => s.redundantCatchAll[block.id] ?? false);
  // A projected drop reorders the rows before the backend confirms it, so the
  // saved redundancy verdict only holds while both orders agree.
  const catchAllRedundant = catchAllRedundantOnScreen(
    savedCatchAllRedundant,
    rules.map((r) => r.id),
    orderedRules.map((r) => r.id),
  );

  return (
    <>
      {rules.length === 0 ? (
        <div className="hint" style={{ padding: "4px 0 8px" }}>
          {t("routes.block.empty")}
        </div>
      ) : (
        // Delete lives in the rule sheet and reorder is a drag handle, so a
        // narrow phone row keeps room for the summary instead of four buttons.
        <div className="routing-rules">
          <DndContext sensors={sensors} collisionDetection={closestCenter} onDragEnd={onDragEnd}>
            <SortableContext
              items={orderedRules.map((r) => r.id)}
              strategy={verticalListSortingStrategy}
            >
              {orderedRules.map((rule, index) => (
                <Sortable key={rule.id} id={rule.id} disabled={reorderBlocked}>
                  {(bindings) => (
                    <ListRow
                      drag={{ bindings, label: t("settings.routingReorder") }}
                      icon={ruleIcon(rule)}
                      title={rule.remarks || t("settings.routingRuleDefault", { n: index + 1 })}
                      sub={
                        <>
                          {ruleSummary(rule, t, formatters, () => nameForRule(rule))}
                          {fallbackText(targetForRule(rule)) && (
                            <div style={{ color: "var(--warn)", marginTop: 2 }}>
                              {fallbackText(targetForRule(rule))}
                            </div>
                          )}
                          {groupEngineMismatchText(rule) && (
                            <div style={{ color: "var(--warn)", marginTop: 2 }}>
                              {groupEngineMismatchText(rule)}
                            </div>
                          )}
                          {index === catchAllIndex && (
                            <div style={{ color: "var(--warn)", marginTop: 2 }}>
                              {t(
                                catchAllRedundant
                                  ? "settings.routingCatchAllRedundant"
                                  : "routes.block.catchAll",
                              )}
                            </div>
                          )}
                          {catchAllIndex >= 0 && index > catchAllIndex && rule.enabled && (
                            <div style={{ color: "var(--on-surface-faint)", marginTop: 2 }}>
                              {t("settings.routingUnreachable")}
                            </div>
                          )}
                        </>
                      }
                      disabled={locked}
                      onClick={() => onEditRule(rule)}
                      right={
                        <Switch
                          on={rule.enabled}
                          disabled={locked}
                          onChange={(value) =>
                            order.run(() =>
                              updateRoutingRule(block.id, rule.id, { enabled: value }),
                            )
                          }
                          label={rule.remarks}
                        />
                      }
                    />
                  )}
                </Sortable>
              ))}
            </SortableContext>
          </DndContext>
        </div>
      )}
      <Btn
        variant="tonal"
        sm
        icon="add"
        disabled={locked}
        onClick={onAddRule}
        style={{ marginTop: 10 }}
      >
        {t("settings.routingAddRule")}
      </Btn>
      <div className="hint" style={{ margin: "14px 0 6px" }}>
        {t("settings.rulePresets")}
      </div>
      {/* One scrollable line: wrapped chips took three rows on a phone. */}
      <div className="chip-scroller">
        {QUICK_RULES.map((quick) => (
          <Chip
            key={quick.id}
            icon={quick.icon}
            disabled={locked}
            onClick={() =>
              order.run(() => addRoutingRule(block.id, makeQuickRule(quick, t(quick.labelKey))))
            }
          >
            {t(quick.labelKey)}
          </Chip>
        ))}
      </div>
    </>
  );
}
