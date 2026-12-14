// ============================================================
// features/routes/RuleList.tsx
// The rules of one block: drag to reorder, a switch per rule, tap to edit,
// and the quick-add chips for common rules.
// ============================================================

import { closestCenter, DndContext, type DragEndEvent } from "@dnd-kit/core";
import { SortableContext, verticalListSortingStrategy } from "@dnd-kit/sortable";
import { Btn, Chip, ListRow, Sortable, Switch, useSortableSensors } from "../../components";
import type { RoutingRule } from "../../generated/bindings";
import { useFormatters, useT } from "../../i18n";
import type { RuleBlock } from "../../lib/routes";
import { useAppStore } from "../../store/useAppStore";
import { useProfileLabels } from "../profiles/labels";
import { activeEngine as resolveActiveEngine } from "../proxy-groups/labels";
import { ruleIcon, ruleSummary } from "../settings/helpers";
import { makeQuickRule, QUICK_RULES } from "../settings/rule-presets";
import { outboundLabel, routeTargetLabel, useTargetFallbackText } from "./labels";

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
  const profileName = (tag: string) => outboundLabel(tag, t, labels, proxyGroups);
  // A typed target names its destination unambiguously (a profile id can
  // collide with the legacy group: encoding); the string field is only the
  // fallback for rules saved before typed targets existed.
  const nameForRule = (rule: RoutingRule): string =>
    rule.target
      ? routeTargetLabel(rule.target, t, labels, proxyGroups)
      : profileName(rule.outboundTag);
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
  const onDragEnd = ({ active, over }: DragEndEvent) => {
    if (!over || active.id === over.id) return;
    const from = rules.findIndex((r) => r.id === active.id);
    const to = rules.findIndex((r) => r.id === over.id);
    if (from !== -1 && to !== -1) void reorderRoutingRules(block.id, from, to);
  };
  const catchAllIds = useAppStore((s) => s.catchAllRules[block.id]);
  const catchAllIndex = rules.findIndex((r) => catchAllIds?.includes(r.id) ?? false);
  const catchAllRedundant = useAppStore((s) => s.redundantCatchAll[block.id] ?? false);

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
            <SortableContext items={rules.map((r) => r.id)} strategy={verticalListSortingStrategy}>
              {rules.map((rule, index) => (
                <Sortable key={rule.id} id={rule.id}>
                  {(bindings) => (
                    <ListRow
                      drag={{ bindings, label: t("settings.routingReorder") }}
                      icon={ruleIcon(rule)}
                      title={rule.remarks || t("settings.routingRuleDefault", { n: index + 1 })}
                      sub={
                        <>
                          {ruleSummary(rule, t, formatters, () => nameForRule(rule))}
                          {fallbackText(rule.outboundTag) && (
                            <div style={{ color: "var(--warn)", marginTop: 2 }}>
                              {fallbackText(rule.outboundTag)}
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
                      onClick={() => onEditRule(rule)}
                      right={
                        <Switch
                          on={rule.enabled}
                          onChange={(value) =>
                            void updateRoutingRule(block.id, rule.id, { enabled: value })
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
      <Btn variant="tonal" sm icon="add" onClick={onAddRule} style={{ marginTop: 10 }}>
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
            onClick={() => void addRoutingRule(block.id, makeQuickRule(quick, t(quick.labelKey)))}
          >
            {t(quick.labelKey)}
          </Chip>
        ))}
      </div>
    </>
  );
}
