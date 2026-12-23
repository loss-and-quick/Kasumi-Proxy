// ============================================================
// features/routes/RuleBlockSheet.tsx
// One block's editor: its name and rules. A block can sit in several routes,
// so the sheet says where else an edit lands and offers a copy for just the
// route it was opened from.
// ============================================================

import { lazy, Suspense, useEffect, useLayoutEffect, useRef, useState } from "react";
import {
  Btn,
  confirm,
  Icon,
  IconBtn,
  routeOrderKey,
  ruleOrderKey,
  Sheet,
  useListWrite,
} from "../../components";
import type { RoutingRule } from "../../generated/bindings";
import { useFormatters, useT } from "../../i18n";
import { type RuleBlock, routesUsing } from "../../lib/routes";
import { errorCode, ReportedError } from "../../store/errors";
import { useAppStore } from "../../store/useAppStore";
import { BlockNameField } from "./BlockNameField";
import { routeName } from "./labels";
import { RuleList } from "./RuleList";

const RoutingRuleSheet = lazy(() =>
  import("../settings/RoutingRuleSheet").then((module) => ({ default: module.RoutingRuleSheet })),
);
const RoutingRulesIOSheet = lazy(() =>
  import("../settings/RoutingRulesIOSheet").then((module) => ({
    default: module.RoutingRulesIOSheet,
  })),
);

export function RuleBlockSheet({
  blockId,
  routeId,
  onClose,
  onForked,
}: {
  /** The block shown; `null` keeps the sheet closed. */
  blockId: string | null;
  /** The route the block was opened from, if any. */
  routeId: string | null;
  onClose: () => void;
  /** The route got its own copy; the sheet should show that one now. */
  onForked: (copyId: string) => void;
}) {
  const t = useT();
  const formatters = useFormatters();
  const liveBlock = useAppStore((s) => s.ruleBlocks.find((b) => b.id === blockId));
  const routes = useAppStore((s) => s.routes);
  const renameRuleBlock = useAppStore((s) => s.renameRuleBlock);
  const removeRuleBlock = useAppStore((s) => s.removeRuleBlock);
  const forkRuleBlock = useAppStore((s) => s.forkRuleBlock);
  const removeRouteBlock = useAppStore((s) => s.removeRouteBlock);
  // The revision this sheet was rendered from: structural writes are conditional on it.
  const revision = useAppStore((s) => s.stateRevision);
  const addRoutingRule = useAppStore((s) => s.addRoutingRule);
  const updateRoutingRule = useAppStore((s) => s.updateRoutingRule);
  const removeRoutingRule = useAppStore((s) => s.removeRoutingRule);

  const [ruleSheet, setRuleSheet] = useState<{
    rule: RoutingRule | null;
    revision: number;
    block: RuleBlock;
  } | null>(null);
  const [ioBlock, setIoBlock] = useState<RuleBlock | null>(null);
  // Delayed completions close only this sheet instance: if the operator
  // dismissed it and opened a replacement sheet, a late completion from
  // here must not close (and discard the draft of) the replacement.
  const mountedRef = useRef(true);
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);
  const closeIfMounted = () => {
    if (mountedRef.current) onClose();
  };
  const ruleSheetRef = useRef(ruleSheet);
  const ioBlockRef = useRef(ioBlock);
  const nameDraftRef = useRef(false);
  const [nameDraftUnsaved, setNameDraftUnsaved] = useState(false);
  // Refs mirror committed state only: a discarded render must not leave a
  // value here that async completions then trust.
  useLayoutEffect(() => {
    ruleSheetRef.current = ruleSheet;
    ioBlockRef.current = ioBlock;
    nameDraftRef.current = nameDraftUnsaved;
  });
  const fallback = ruleSheet?.block ?? ioBlock;
  const block = liveBlock ?? (fallback?.id === blockId ? fallback : undefined);

  const route = routes.find((r) => r.id === routeId);
  const usedIn = block ? routesUsing(routes, block.id) : [];
  const elsewhere = usedIn.filter((r) => r.id !== routeId);
  const rules = useListWrite(ruleOrderKey(blockId ?? ""));
  const routeOrder = useListWrite(routeOrderKey(routeId ?? ""));
  // Deleting a shared block removes a step from every route containing it.
  const deletion = useListWrite(
    ruleOrderKey(blockId ?? ""),
    ...usedIn.map((r) => routeOrderKey(r.id)),
  );

  if (!block) return null;

  const saveRule = (rule: RoutingRule) => {
    // What the sheet was opened for decides: an edit of a rule deleted meanwhile
    // is rejected by the backend, not turned into a create that brings it back.
    if (!ruleSheet) return;
    rules.run(async () => {
      try {
        if (ruleSheet.rule) await updateRoutingRule(block.id, rule.id, rule, ruleSheet.revision);
        else await addRoutingRule(block.id, rule, ruleSheet.revision);
      } catch (e: unknown) {
        // A definite conflict (nothing written) carries the still-open
        // draft onto the fresh canonical revision for an explicit
        // re-save; ambiguous outcomes never do.
        if (errorCode(e instanceof ReportedError ? e.cause : e) === "revisionConflict") {
          const fresh = useAppStore.getState().stateRevision;
          setRuleSheet((cur) => (cur ? { ...cur, revision: fresh } : cur));
        }
        throw e;
      }
      if (mountedRef.current) setRuleSheet(null);
    });
  };

  const takeOutOfRoute = () => {
    if (!route) return;
    void routeOrder.run(async () => {
      await removeRouteBlock(route.id, block.id, revision);
      // Detachment closes this sheet only when no child draft was admitted
      // meanwhile; an open editor keeps its draft (the block still exists).
      if (
        mountedRef.current &&
        !ruleSheetRef.current &&
        !ioBlockRef.current &&
        !nameDraftRef.current
      )
        onClose();
    });
  };

  const deleteBlock = async () => {
    const ok = await confirm({
      title: t("routes.block.deleteTitle", { name: block.name }),
      body:
        usedIn.length > 0
          ? t("routes.block.deleteBodyUsed", {
              routes: formatters.formatList(usedIn.map((r) => routeName(r, t))),
            })
          : undefined,
      confirmLabel: t("routes.block.delete"),
    });
    if (!ok) return;
    // A route may have started using the block while confirmation was open.
    const current = routesUsing(useAppStore.getState().routes, block.id);
    // Close only once the write answered: a rejected delete keeps the sheet open.
    void deletion.run(
      async () => {
        await removeRuleBlock(block.id, revision);
        closeIfMounted();
      },
      current.map((r) => routeOrderKey(r.id)),
    );
  };

  // The rule editor and import sheets sit beside this one, not inside it: a
  // sheet's transform would pin a nested fixed overlay to its own box.
  return (
    <>
      <Sheet
        open
        title={block.name}
        onClose={onClose}
        headRight={
          <IconBtn
            name="swap_vert"
            sm
            title={t("settings.routingImportExport")}
            disabled={rules.locked || routeOrder.locked}
            onClick={() => setIoBlock(block)}
          />
        }
      >
        <BlockNameField
          blockId={block.id}
          name={block.name}
          revision={revision}
          locked={rules.locked || routeOrder.locked}
          label={t("routes.block.name")}
          onDraftChange={setNameDraftUnsaved}
          onRename={(id, name, baseRevision, onSaved) =>
            rules.run(async () => {
              await renameRuleBlock(id, name, baseRevision);
              onSaved();
            })
          }
        />
        {elsewhere.length > 0 && (
          <div className="route-shared-note">
            <Icon name="layers" />
            <div style={{ flex: 1, minWidth: 0 }}>
              {t("routes.block.sharedNote", {
                routes: formatters.formatList(elsewhere.map((r) => routeName(r, t))),
              })}
              {route && (
                <Btn
                  variant="text"
                  sm
                  icon="content_copy"
                  style={{ marginTop: 4, marginLeft: -8 }}
                  disabled={routeOrder.locked || rules.locked}
                  onClick={() =>
                    void routeOrder.run(async () => {
                      const copyId = await forkRuleBlock(block.id, route.id, revision, block);
                      if (mountedRef.current) onForked(copyId);
                    })
                  }
                >
                  {t("routes.block.fork", { route: routeName(route, t) })}
                </Btn>
              )}
            </div>
          </div>
        )}

        <RuleList
          block={block}
          onEditRule={(rule) => {
            if (!routeOrder.locked) setRuleSheet({ rule, revision, block });
          }}
          onAddRule={() => {
            if (!routeOrder.locked) setRuleSheet({ rule: null, revision, block });
          }}
        />

        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 20 }}>
          {route && (
            <Btn
              variant="outline"
              icon="close"
              disabled={routeOrder.locked}
              onClick={takeOutOfRoute}
            >
              {t("routes.block.removeFromRoute")}
            </Btn>
          )}
          <Btn variant="error" icon="delete" disabled={deletion.locked} onClick={deleteBlock}>
            {t("routes.block.delete")}
          </Btn>
        </div>
      </Sheet>

      {ruleSheet && (
        <Suspense fallback={null}>
          <RoutingRuleSheet
            open
            locked={rules.locked || routeOrder.locked}
            rule={ruleSheet.rule}
            onClose={() => setRuleSheet(null)}
            onSave={saveRule}
            onDelete={(id) =>
              rules.run(async () => {
                try {
                  await removeRoutingRule(block.id, id, ruleSheet.revision);
                } catch (e: unknown) {
                  if (errorCode(e instanceof ReportedError ? e.cause : e) === "revisionConflict") {
                    const fresh = useAppStore.getState().stateRevision;
                    setRuleSheet((cur) => (cur ? { ...cur, revision: fresh } : cur));
                  }
                  throw e;
                }
                if (mountedRef.current) setRuleSheet(null);
              })
            }
          />
        </Suspense>
      )}
      {ioBlock && (
        <Suspense fallback={null}>
          <RoutingRulesIOSheet
            key={block.id}
            open
            blockId={block.id}
            onClose={() => setIoBlock(null)}
          />
        </Suspense>
      )}
    </>
  );
}
