// ============================================================
// TargetPickerSheet.tsx
// Picking a typed route target: the built-in outbounds, a proxy group, or
// a profile. The sheet speaks RouteTarget at its boundary; the string
// values inside the list are local row ids, never domain tags. A group
// whose engine differs from the active target's engine carries the mismatch
// as an advisory reason but stays pickable: routes serve profiles on either
// engine, and the engine that runs a given route is not known here. The
// backend stays the authority that refuses a cross-engine build.
// ============================================================

import { type ReactNode, useDeferredValue, useMemo, useState } from "react";
import { BesideSheet, Icon, Ping, SectionLabel, Sheet } from "../../components";
import type { RouteTarget } from "../../generated/bindings";
import { useFormatters, useT } from "../../i18n";
import { fuzzyFilterSort, fuzzyScore, NO_MATCH } from "../../lib/fuzzy";
import { profileSearchText } from "../../lib/profile-utils";
import { useAppStore } from "../../store/useAppStore";
import { useOrderedProfiles } from "../profiles/order";
import { PickerRow, pickerSections } from "../profiles/ProfilePicker";
import { ProfileMetaLine } from "../profiles/ProfileRow";
import { groupEngineMismatch, activeEngine as resolveActiveEngine } from "./labels";

const CHOICE_PREFIX = "choice:";

function encodeChoice(kind: "active" | "direct" | "block" | "proxyGroup", id?: string): string {
  return `${CHOICE_PREFIX}${kind}${id ? `:${id}` : ""}`;
}

export function TargetPickerSheet({
  title,
  value,
  includeBuiltins = true,
  includeProfiles = true,
  closeOnPick = true,
  disabled = false,
  onPick,
  onClose,
}: {
  title?: string;
  value: RouteTarget;
  includeBuiltins?: boolean;
  includeProfiles?: boolean;
  closeOnPick?: boolean;
  /** A write is in flight: choices stay visible but cannot be picked. */
  disabled?: boolean;
  onPick: (target: RouteTarget) => void;
  onClose: () => void;
}) {
  const t = useT();
  const { formatNumber } = useFormatters();
  const groups = useAppStore((s) => s.proxyGroups) ?? [];
  const orgGroups = useAppStore((s) => s.groups);
  const tests = useAppStore((s) => s.testResults);
  const activeId = useAppStore((s) => s.activeId);
  const activeTarget = useAppStore((s) => s.activeTarget);
  const resolutions = useAppStore((s) => s.coreResolutions);
  const ordered = useOrderedProfiles();
  const [query, setQuery] = useState("");
  const deferred = useDeferredValue(query);

  const serviceEngine = useAppStore((s) => s.service.engine);
  const activeEngine = resolveActiveEngine({
    activeId,
    activeTarget,
    proxyGroups: groups,
    resolutions,
    serviceEngine,
  });

  const sections = useMemo(() => {
    const found = deferred.trim() ? fuzzyFilterSort(ordered, deferred, profileSearchText) : ordered;
    return pickerSections(found, orgGroups, deferred);
  }, [ordered, orgGroups, deferred]);

  const shownGroups = deferred.trim()
    ? groups.filter((g) => fuzzyScore(g.name, deferred) > NO_MATCH)
    : groups;

  const pick = (target: RouteTarget) => {
    if (disabled) return;
    onPick(target);
    if (closeOnPick) onClose();
  };

  const builtinRows: { target: RouteTarget; label: string; icon: string }[] = includeBuiltins
    ? [
        { target: { kind: "active" }, label: t("routes.out.proxy"), icon: "shield_moon" },
        { target: { kind: "direct" }, label: t("routes.out.direct"), icon: "near_me" },
        { target: { kind: "block" }, label: t("routes.out.block"), icon: "block" },
      ]
    : [];

  const row = (
    selected: boolean,
    disabled: boolean,
    why: string | undefined,
    onClick: () => void,
    children: ReactNode,
    key: string,
  ) => (
    <PickerRow key={key} selected={selected} disabled={disabled} onClick={onClick}>
      {children}
      {why && <span className="picker-row-why">{why}</span>}
    </PickerRow>
  );

  return (
    <BesideSheet>
      <Sheet open full title={title ?? t("proxyGroups.picker.title")} onClose={onClose}>
        <div className="picker-search">
          <Icon name="search" />
          <input
            className="input"
            type="search"
            value={query}
            placeholder={t("profiles.searchPlaceholder")}
            aria-label={t("profiles.searchPlaceholder")}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
        <div role="listbox" aria-label={title ?? t("proxyGroups.picker.title")}>
          {builtinRows.map(({ target, label, icon }) =>
            row(
              JSON.stringify(value) === JSON.stringify(target),
              disabled,
              undefined,
              () => pick(target),
              <>
                <Icon name={icon} className="picker-row-icon" />
                <span className="picker-row-text picker-row-name truncate">{label}</span>
              </>,
              encodeChoice(target.kind as "active" | "direct" | "block"),
            ),
          )}
          {shownGroups.length > 0 && (
            <SectionLabel
              action={<span className="group-count">{formatNumber(shownGroups.length)}</span>}
            >
              {t("proxyGroups.title")}
            </SectionLabel>
          )}
          {shownGroups.map((group) => {
            const mismatch = groupEngineMismatch(group, activeEngine);
            const why = mismatch ? t("proxyGroups.picker.engineMismatch") : undefined;
            const selected = value.kind === "proxyGroup" && value.id === group.id;
            return row(
              selected,
              disabled,
              why,
              () => pick({ kind: "proxyGroup", id: group.id }),
              <>
                <Icon name="hub" className="picker-row-icon" />
                <span className="picker-row-text">
                  <span className="picker-row-name truncate" dir="auto">
                    {group.name}
                  </span>
                  <span className="lr-sub">
                    {t(
                      group.mode === "manual" ? "proxyGroups.mode.manual" : "proxyGroups.mode.auto",
                    )}
                    {" · "}
                    {group.engine}
                  </span>
                </span>
              </>,
              encodeChoice("proxyGroup", group.id),
            );
          })}
          {includeProfiles &&
            sections.map(({ group, profiles }) => (
              <div key={group.id}>
                <SectionLabel
                  action={<span className="group-count">{formatNumber(profiles.length)}</span>}
                >
                  {group.name}
                </SectionLabel>
                {profiles.map((p) => {
                  const selected = value.kind === "profile" && value.id === p.meta.id;
                  return row(
                    selected,
                    disabled,
                    undefined,
                    () => pick({ kind: "profile", id: p.meta.id }),
                    <>
                      <span className="picker-row-text">
                        <span className="picker-row-name truncate" dir="auto">
                          {p.meta.remarks}
                        </span>
                        <ProfileMetaLine profile={p} active={selected} />
                      </span>
                      {tests[p.meta.id]?.ping != null && <Ping value={tests[p.meta.id].ping} />}
                    </>,
                    p.meta.id,
                  );
                })}
              </div>
            ))}
          {shownGroups.length === 0 &&
            builtinRows.length === 0 &&
            (!includeProfiles || sections.length === 0) && (
              <div className="select-empty">{t("common.noMatches")}</div>
            )}
        </div>
      </Sheet>
    </BesideSheet>
  );
}
