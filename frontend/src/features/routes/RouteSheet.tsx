// ============================================================
// features/routes/RouteSheet.tsx
// Create a route or change who it applies to. Whole groups are the steady
// choice (new profiles of a subscription join on their own); single profiles
// can be picked inside a group. A profile or group another route has is
// marked, and picking it here moves it.
// ============================================================

import { useEffect, useMemo, useRef, useState } from "react";
import {
  Btn,
  confirm,
  Field,
  Icon,
  IconBtn,
  ListRow,
  RowToggle,
  routeOrderKey,
  SectionLabel,
  Segmented,
  Sheet,
  useListWrite,
} from "../../components";
import type { Route } from "../../generated/bindings";
import { useFormatters, useT } from "../../i18n";
import { profileEndpointLabel, profileSearchText } from "../../lib/profile-utils";
import {
  isDefaultRoute,
  routeBlocks,
  routeEnabled,
  routeFinal,
  routeGroups,
  routeProfiles,
} from "../../lib/routes";
import { errorCode, ReportedError } from "../../store/errors";
import { useAppStore } from "../../store/useAppStore";
import { useOrderedProfiles } from "../profiles/order";
import { routeName } from "./labels";
import { canSaveRouteDraft } from "./routeSave";

const SEARCH_FROM = 8;

export function RouteSheet({
  routeId,
  copyFrom,
  onClose,
  onCreated,
}: {
  /** The route to edit; `null` creates one. */
  routeId: string | null;
  /** Offered as "same blocks as …" when creating. */
  copyFrom: Route;
  onClose: () => void;
  onCreated: (id: string) => void;
}) {
  const t = useT();
  const formatters = useFormatters();
  const routes = useAppStore((s) => s.routes);
  const groups = useAppStore((s) => s.groups);
  // Listed as on the Profiles screen, so a profile is where it is expected.
  const profiles = useOrderedProfiles();
  const saveRoute = useAppStore((s) => s.saveRoute);
  const addRoute = useAppStore((s) => s.addRoute);
  const removeRoute = useAppStore((s) => s.removeRoute);
  const notify = useAppStore((s) => s.notify);

  const revision = useAppStore((s) => s.stateRevision);
  const [opening, setOpening] = useState(() => ({
    route: routes.find((r) => r.id === routeId),
    revision,
  }));
  const route = opening.route;
  const creating = routeId === null;
  const [name, setName] = useState(() => route?.name ?? t("routes.newName", { n: routes.length }));
  const [start, setStart] = useState<"empty" | "copy">("empty");
  const [enabled, setEnabled] = useState(() => (route ? routeEnabled(route) : true));
  const [pickedGroups, setPickedGroups] = useState(() => new Set(route ? routeGroups(route) : []));
  const [pickedProfiles, setPickedProfiles] = useState(
    () => new Set(route ? routeProfiles(route) : []),
  );
  const [open, setOpen] = useState<Set<string>>(() => new Set());
  const [query, setQuery] = useState("");

  // Who else has each group and profile, to mark them and to say a pick moves them.
  const owner = useMemo(() => {
    const groupsOf = new Map<string, Route>();
    const profilesOf = new Map<string, Route>();
    for (const r of routes) {
      if (r.id === routeId) continue;
      for (const g of routeGroups(r)) groupsOf.set(g, r);
      for (const p of routeProfiles(r)) profilesOf.set(p, r);
    }
    return { groupsOf, profilesOf };
  }, [routes, routeId]);

  // Assigning a profile or folder can also remove it from the previous route.
  const affected = new Set<string>([routeId ? routeOrderKey(routeId) : "new-route"]);
  if (creating && start === "copy") affected.add(routeOrderKey(copyFrom.id));
  for (const id of pickedGroups) {
    const previous = owner.groupsOf.get(id);
    if (previous) affected.add(routeOrderKey(previous.id));
  }
  for (const id of pickedProfiles) {
    const previous = owner.profilesOf.get(id);
    if (previous) affected.add(routeOrderKey(previous.id));
  }
  const routeOrder = useListWrite(...affected);

  const dirty =
    !route ||
    name !== route.name ||
    enabled !== routeEnabled(route) ||
    !sameSet(pickedGroups, routeGroups(route)) ||
    !sameSet(pickedProfiles, routeProfiles(route));

  const toggle = (set: Set<string>, id: string) => {
    const next = new Set(set);
    if (!next.delete(id)) next.add(id);
    return next;
  };

  // A delayed completion must close only this sheet instance: if the user
  // dismissed it and opened a replacement form, the old completion would
  // otherwise close (and lose) the new draft.
  const mountedRef = useRef(true);
  useEffect(() => {
    // Restore on setup too: StrictMode replays effects in development, and
    // the cleanup alone would leave the flag cleared for this mount.
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);
  const closeIfMounted = () => {
    if (mountedRef.current) onClose();
  };

  const [conflicted, setConflicted] = useState(false);
  const [unreconciled, setUnreconciled] = useState(false);
  // A definite conflict reconciles the draft against the canonical route
  // from the same snapshot that supplies the fresh revision: untouched
  // fields refresh from canonical, edited fields keep the operator's values
  // (the notice makes the next Save an explicit overwrite of competing
  // edits). Ambiguous outcomes never advance anything.
  const reconcilePastConflict = () => {
    const state = useAppStore.getState();
    // The recovery read may have failed or timed out, leaving the cache at
    // the very revision that just conflicted: no reviewed snapshot exists
    // yet, so the draft stays unreconciled (and unsavable) until the form is
    // reopened against a fresh snapshot. Never claim a reconciliation the
    // cache cannot support.
    if (state.stateRevision <= opening.revision) {
      setUnreconciled(true);
      return;
    }
    const baseRoute = opening.route;
    const canonical = baseRoute ? state.routes.find((r) => r.id === baseRoute.id) : undefined;
    if (canonical && baseRoute) {
      if (name === baseRoute.name) setName(canonical.name);
      if (enabled === routeEnabled(baseRoute)) setEnabled(routeEnabled(canonical));
      if (sameSet(pickedGroups, routeGroups(baseRoute)))
        setPickedGroups(new Set(routeGroups(canonical)));
      if (sameSet(pickedProfiles, routeProfiles(baseRoute)))
        setPickedProfiles(new Set(routeProfiles(canonical)));
    }
    // A deleted route stays deleted: never fall back to the opening
    // snapshot as a save target under the fresh revision.
    setOpening({ route: canonical, revision: state.stateRevision });
    setUnreconciled(false);
    setConflicted(true);
  };

  const save = () => {
    if (unreconciled) {
      notify(t("routes.conflictUnreconciled"));
      return;
    }
    if (!canSaveRouteDraft(routeId, !!route, () => notify(t("routes.missing")))) return;
    routeOrder.run(async () => {
      const trimmed = name.trim() || t("routes.newName", { n: routes.length });
      const scope = { groups: [...pickedGroups], profiles: [...pickedProfiles] };
      try {
        if (route) {
          await saveRoute({ ...route, name: trimmed, enabled, ...scope }, opening.revision);
        } else if (creating) {
          const id = await addRoute(
            trimmed,
            {
              ...scope,
              ...(start === "copy"
                ? { blocks: routeBlocks(copyFrom), finalOutbound: routeFinal(copyFrom) }
                : {}),
            },
            opening.revision,
          );
          if (mountedRef.current) onCreated(id);
        }
      } catch (e: unknown) {
        if (errorCode(e instanceof ReportedError ? e.cause : e) === "revisionConflict") {
          reconcilePastConflict();
        }
        throw e;
      }
      closeIfMounted();
    });
  };

  const remove = async () => {
    if (unreconciled) {
      notify(t("routes.conflictUnreconciled"));
      return;
    }
    if (!route) return;
    const ok = await confirm({
      title: t("routes.deleteTitle", { name: route.name }),
      body: t("routes.deleteBody"),
      confirmLabel: t("routes.delete"),
    });
    if (!ok) return;
    void routeOrder.run(async () => {
      try {
        await removeRoute(route.id, opening.revision);
      } catch (e: unknown) {
        if (errorCode(e instanceof ReportedError ? e.cause : e) === "revisionConflict") {
          reconcilePastConflict();
        }
        throw e;
      }
      closeIfMounted();
    });
  };

  if (route && isDefaultRoute(route)) {
    const others = routes.filter((r) => !isDefaultRoute(r));
    return (
      <Sheet open title={routeName(route, t)} onClose={onClose}>
        <div className="hint" style={{ marginBottom: 12 }}>
          {t("routes.defaultAbout")}
        </div>
        {others.length > 0 && (
          <div className="hint">
            {t("routes.defaultOthers", {
              routes: formatters.formatList(others.map((r) => r.name)),
            })}
          </div>
        )}
      </Sheet>
    );
  }

  const q = query.trim().toLowerCase();
  const profilesOf = (groupId: string) => profiles.filter((p) => p.meta.groupId === groupId);
  const check = (on: boolean) => (on ? "check_box" : "check_box_outline_blank");
  const movesFrom = (other: Route | undefined) =>
    other ? t("routes.scope.nowIn", { route: routeName(other, t) }) : undefined;

  const profileRow = (p: (typeof profiles)[number], viaGroup: boolean, showGroup: boolean) => {
    const listed = pickedProfiles.has(p.meta.id);
    const other = owner.profilesOf.get(p.meta.id);
    const group = groups.find((g) => g.id === p.meta.groupId)?.name;
    const server = profileEndpointLabel(p);
    // Namesakes from one provider differ only in protocol and server.
    const sub = [
      p.protocol,
      server !== p.protocol ? server : undefined,
      showGroup ? group : undefined,
      !listed && viaGroup && !other ? t("routes.scope.viaGroup") : undefined,
      listed ? undefined : movesFrom(other),
    ]
      .filter(Boolean)
      .join(" · ");
    return (
      <div key={p.meta.id} className="route-scope-profile">
        <ListRow
          icon={check(listed || (viaGroup && !other))}
          title={p.meta.remarks}
          sub={sub || undefined}
          onClick={() => {
            if (!routeOrder.locked) setPickedProfiles((s) => toggle(s, p.meta.id));
          }}
        />
      </div>
    );
  };

  return (
    <Sheet
      open
      title={route ? routeName(route, t) : t("routes.new")}
      onClose={onClose}
      beforeClose={async () =>
        !dirty ||
        creating ||
        confirm({
          title: t("routes.discardTitle"),
          confirmLabel: t("editor.discard.action"),
        })
      }
    >
      {unreconciled ? (
        <div className="hint warn" style={{ marginBottom: 10 }}>
          {t("routes.conflictUnreconciled")}
        </div>
      ) : (
        conflicted && (
          <div className="hint warn" style={{ marginBottom: 10 }}>
            {t("routes.conflictTitle")} {t("routes.conflictBody")}
          </div>
        )
      )}
      <Field
        mono={false}
        label={t("routes.name")}
        readOnly={routeOrder.locked}
        value={name}
        onChange={setName}
      />
      {!creating && (
        <RowToggle
          icon="toggle_on"
          title={t("routes.enabled")}
          sub={t("routes.enabledSub")}
          on={enabled}
          onChange={(value) => {
            if (!routeOrder.locked) setEnabled(value);
          }}
        />
      )}
      {creating && routeBlocks(copyFrom).length > 0 && (
        <div style={{ margin: "4px 0 12px" }}>
          <Segmented
            ariaLabel={t("routes.startFrom")}
            label={t("routes.startFrom")}
            value={start}
            onChange={setStart}
            options={[
              { value: "empty", label: t("routes.startEmpty") },
              {
                value: "copy",
                label: t("routes.startCopy", { route: routeName(copyFrom, t) }),
              },
            ]}
          />
          {start === "copy" && (
            <div className="hint" style={{ marginTop: 6 }}>
              {t("routes.startCopyHint")}
            </div>
          )}
        </div>
      )}

      <SectionLabel>{t("routes.scope.title")}</SectionLabel>
      <div className="hint" style={{ marginBottom: 6 }}>
        {t("routes.scope.hint")}
      </div>
      {profiles.length > SEARCH_FROM && (
        <div className="route-search">
          <Icon name="search" />
          <input
            className="input"
            value={query}
            placeholder={t("routes.scope.search")}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
      )}

      {q
        ? profiles
            .filter((p) => profileSearchText(p).includes(q))
            .map((p) => profileRow(p, pickedGroups.has(p.meta.groupId), true))
        : groups.map((g) => {
            const members = profilesOf(g.id);
            const groupOn = pickedGroups.has(g.id);
            const other = owner.groupsOf.get(g.id);
            const expanded = open.has(g.id);
            const listedInside = members.filter((p) => pickedProfiles.has(p.meta.id)).length;
            return (
              <div key={g.id}>
                <ListRow
                  icon={check(groupOn)}
                  title={g.name}
                  sub={[
                    t("profiles.groups.count", { count: members.length }),
                    !groupOn && listedInside > 0
                      ? t("routes.scope.someProfiles", { count: listedInside })
                      : undefined,
                    groupOn ? undefined : movesFrom(other),
                  ]
                    .filter(Boolean)
                    .join(" · ")}
                  onClick={() => {
                    if (!routeOrder.locked) setPickedGroups((s) => toggle(s, g.id));
                  }}
                  right={
                    members.length > 0 ? (
                      <IconBtn
                        name={expanded ? "expand_more" : "chevron_right"}
                        sm
                        title={t("routes.scope.pickProfiles")}
                        onClick={() => setOpen((s) => toggle(s, g.id))}
                      />
                    ) : undefined
                  }
                />
                {expanded && members.map((p) => profileRow(p, groupOn, false))}
              </div>
            );
          })}

      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 20 }}>
        <Btn icon="check" onClick={save} disabled={!dirty || routeOrder.locked}>
          {creating ? t("routes.create") : t("routingSheet.save")}
        </Btn>
        {route && (
          <Btn variant="error" icon="delete" disabled={routeOrder.locked} onClick={remove}>
            {t("routes.delete")}
          </Btn>
        )}
      </div>
    </Sheet>
  );
}

function sameSet(a: Set<string>, b: string[]) {
  return a.size === b.length && b.every((x) => a.has(x));
}
