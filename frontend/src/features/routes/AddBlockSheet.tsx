// ============================================================
// features/routes/AddBlockSheet.tsx
// Put a block into a route at a given place: one already made (shared, not
// copied), a ready-made template, or a new empty one to fill right away.
// ============================================================

import { useState } from "react";
import { Icon, ListRow, routeOrderKey, SectionLabel, Sheet, useListWrite } from "../../components";
import type { BlockPlacement } from "../../generated/bindings";
import { useFormatters, useT } from "../../i18n";
import { routeBlocks, routesUsing, sameBlock } from "../../lib/routes";
import { useAppStore } from "../../store/useAppStore";
import { routeName } from "./labels";
import { BLOCK_TEMPLATES, templateRules } from "./templates";

/** More blocks than this get a filter box. */
const SEARCH_FROM = 6;

export function AddBlockSheet({
  routeId,
  placement,
  onClose,
  onCreated,
}: {
  routeId: string;
  /** Where in the route the block goes, fixed by stable id when the sheet opened. */
  placement: BlockPlacement;
  onClose: () => void;
  /** A new empty block was made: open it to add rules. */
  onCreated: (blockId: string) => void;
}) {
  const t = useT();
  const formatters = useFormatters();
  const routes = useAppStore((s) => s.routes);
  const ruleBlocks = useAppStore((s) => s.ruleBlocks);
  const placeRouteBlock = useAppStore((s) => s.placeRouteBlock);
  const addRuleBlock = useAppStore((s) => s.addRuleBlock);
  // The revision this screen was rendered from: every write below is conditional on it.
  const revision = useAppStore((s) => s.stateRevision);
  const [query, setQuery] = useState("");
  // Held until a route write answers, so a drop cannot overtake it.
  const { locked, run: runWrite } = useListWrite(routeOrderKey(routeId));

  const route = routes.find((r) => r.id === routeId);
  if (!route) return null;
  const inRoute = new Set(routeBlocks(route).map((r) => r.blockId));
  const q = query.trim().toLowerCase();
  const available = ruleBlocks
    .filter((b) => !inRoute.has(b.id))
    .filter((b) => !q || b.name.toLowerCase().includes(q));

  const insertExisting = (blockId: string) => {
    void runWrite(async () => {
      await placeRouteBlock(routeId, blockId, placement, revision);
      onClose();
    });
  };

  return (
    <Sheet open title={t("routes.block.add")} onClose={onClose}>
      <ListRow
        disabled={locked}
        icon="add_circle"
        title={t("routes.block.newEmpty")}
        sub={t("routes.block.newEmptySub")}
        onClick={() =>
          void runWrite(async () => {
            onCreated(
              await addRuleBlock(t("routes.block.newName"), [], {
                routeId,
                placement,
                expectedRevision: revision,
              }),
            );
          })
        }
      />

      {ruleBlocks.length > inRoute.size && (
        <>
          <SectionLabel>{t("routes.block.existing")}</SectionLabel>
          {ruleBlocks.length - inRoute.size > SEARCH_FROM && (
            <div className="route-search">
              <Icon name="search" />
              <input
                className="input"
                value={query}
                placeholder={t("routes.block.search")}
                onChange={(e) => setQuery(e.target.value)}
              />
            </div>
          )}
          {available.map((block) => {
            const usedIn = routesUsing(routes, block.id);
            return (
              <ListRow
                key={block.id}
                disabled={locked}
                icon="layers"
                title={block.name}
                sub={
                  usedIn.length
                    ? `${t("routes.block.rules", { count: block.rules.length })} · ${t(
                        "routes.block.usedIn",
                        { routes: formatters.formatList(usedIn.map((r) => routeName(r, t))) },
                      )}`
                    : `${t("routes.block.rules", { count: block.rules.length })} · ${t("routes.block.unused")}`
                }
                onClick={() => insertExisting(block.id)}
              />
            );
          })}
        </>
      )}

      <SectionLabel>{t("routes.template.title")}</SectionLabel>
      {BLOCK_TEMPLATES.map((template) => (
        <ListRow
          key={template.id}
          disabled={locked}
          icon={template.icon}
          title={t(template.nameKey)}
          sub={t(template.hintKey)}
          onClick={() => {
            const name = t(template.nameKey);
            const rules = templateRules(template, t);
            // Added before: put that block in rather than a second copy.
            const same = ruleBlocks.find((b) => sameBlock(b, { name, rules }));
            if (same && inRoute.has(same.id)) onClose();
            else if (same) insertExisting(same.id);
            else {
              void runWrite(async () => {
                await addRuleBlock(name, rules, {
                  routeId,
                  placement,
                  expectedRevision: revision,
                });
                onClose();
              });
            }
          }}
        />
      ))}
    </Sheet>
  );
}
