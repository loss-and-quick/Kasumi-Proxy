// ============================================================
// features/profiles/ProfilePicker.tsx
// Choosing one profile out of possibly hundreds, many sharing a name: a
// full-height sheet with search, the profiles under their groups in the
// Profiles screen's order, each row with its protocol, host:port and ping.
// ============================================================

import { type ReactNode, useDeferredValue, useMemo, useRef, useState } from "react";
import {
  BesideSheet,
  EngineTag,
  Icon,
  MiddleEllipsis,
  Ping,
  SectionLabel,
  Sheet,
} from "../../components";
import type { CoreEngine, Group, Profile, ProxyGroup, RouteTarget } from "../../generated/bindings";
import { useT } from "../../i18n";
import { fuzzyFilterSort, fuzzyScore, NO_MATCH } from "../../lib/fuzzy";
import { profileSearchText } from "../../lib/profile-utils";
import { getMemberDisplayName, resolveEffectiveMemberKey } from "../../lib/proxy-groups";
import { routeTargetFromLegacy } from "../../lib/routes";
import { useIsWide } from "../../lib/useIsWide";
import { type ProfileTest, useAppStore } from "../../store/useAppStore";
import { useProfileLabels } from "./labels";
import { groupSections, useOrderedProfiles } from "./order";
import { ProfileMetaLine } from "./ProfileRow";

/** A choice listed above the profiles, such as a built-in outbound. */
export type PickerChoice = { value: string; label: string; icon: string };

export type PickerSection = { group: Pick<Group, "id" | "name">; profiles: Profile[] };

/** What a search leaves, under its groups; matches rank best first, as on the Profiles screen. */
export function pickerSections(
  profiles: Profile[],
  groups: Pick<Group, "id" | "name">[],
  query: string,
): PickerSection[] {
  const found = query.trim() ? fuzzyFilterSort(profiles, query, profileSearchText) : profiles;
  return groupSections(found, groups);
}

export function ProfilePickerList({
  sections,
  choices,
  proxyGroups = [],
  rootEngines,
  rootEnginesLoading = false,
  rootEnginesFailed = false,
  value = "",
  target,
  tests,
  blocked,
  onPick,
}: {
  sections: PickerSection[];
  choices: PickerChoice[];
  proxyGroups?: ProxyGroup[];
  rootEngines?: ReadonlySet<CoreEngine>;
  rootEnginesLoading?: boolean;
  rootEnginesFailed?: boolean;
  value?: string;
  target?: RouteTarget | null;
  tests: Record<string, Pick<ProfileTest, "ping">>;
  /** Profiles shown but not pickable, each with why. */
  blocked?: ReadonlyMap<string, string>;
  onPick: (value: string, target: RouteTarget) => void;
}) {
  const t = useT();
  const groupRuntimes = useAppStore((s) => s.groupRuntimes);
  const profiles = useAppStore((s) => s.profiles);

  return (
    <div role="listbox">
      {choices.map((choice) => {
        const choiceSelected = target
          ? (target.kind === "active" && (choice.value === "proxy" || choice.value === "active")) ||
            (target.kind === "direct" && choice.value === "direct") ||
            (target.kind === "block" && choice.value === "block")
          : choice.value === value;
        const choiceTarget: RouteTarget =
          choice.value === "proxy" || choice.value === "active"
            ? { kind: "active" }
            : choice.value === "direct"
              ? { kind: "direct" }
              : choice.value === "block"
                ? { kind: "block" }
                : routeTargetFromLegacy(choice.value);
        return (
          <PickerRow
            key={choice.value}
            selected={choiceSelected}
            onClick={() => onPick(choice.value, choiceTarget)}
          >
            <Icon name={choice.icon} className="picker-row-icon" />
            <span className="picker-row-text picker-row-name truncate">{choice.label}</span>
          </PickerRow>
        );
      })}

      {proxyGroups.length > 0 && (
        <div>
          <SectionLabel action={<span className="group-count">{proxyGroups.length}</span>}>
            {t("profilePicker.proxyGroups")}
          </SectionLabel>
          {proxyGroups.map((g) => {
            const isGroupSelected = target
              ? target.kind === "proxyGroup" && target.id === g.id
              : value === g.id || value === `group:${g.id}`;
            const crossEngine =
              rootEngines != null &&
              rootEngines.size > 0 &&
              (rootEngines.size !== 1 || !rootEngines.has(g.engine));
            const [rootEngine] = rootEngines ?? [];
            const blockedReason = isGroupSelected
              ? null
              : rootEnginesLoading
                ? t("app.loading")
                : rootEnginesFailed
                  ? t("overview.failed")
                  : crossEngine
                    ? rootEngines?.size === 1
                      ? t("profilePicker.engineMismatch", { engine: rootEngine })
                      : t("profilePicker.engineMismatchMixed")
                    : (blocked?.get(g.id) ?? blocked?.get(`group:${g.id}`));
            const isDisabled = blockedReason != null;

            const runtime = groupRuntimes[g.id];
            const effectiveKey = resolveEffectiveMemberKey(runtime);
            const effectiveMember = effectiveKey
              ? g.members.find((m) => m.key === effectiveKey)
              : undefined;
            const effectiveMemberName = effectiveMember
              ? getMemberDisplayName(effectiveMember, profiles)
              : undefined;

            const groupTarget: RouteTarget = { kind: "proxyGroup", id: g.id };

            return (
              <PickerRow
                key={g.id}
                selected={isGroupSelected}
                disabled={isDisabled}
                onClick={() => onPick(`group:${g.id}`, groupTarget)}
              >
                <span className="picker-row-text">
                  <span className="picker-row-name truncate" dir="auto">
                    {g.name}
                  </span>
                  <span
                    style={{
                      display: "flex",
                      alignItems: "center",
                      gap: 6,
                      fontSize: 12,
                      color: "var(--on-surface-variant)",
                      marginTop: 2,
                    }}
                  >
                    <span
                      className="chip"
                      style={{
                        fontSize: 10.5,
                        padding: "1px 5px",
                        borderRadius: 4,
                        background: "var(--sc)",
                        color: "var(--on-surface)",
                      }}
                    >
                      {g.mode === "autoLatency"
                        ? t("proxyGroups.mode.auto")
                        : t("proxyGroups.mode.manual")}
                    </span>
                    <EngineTag engine={g.engine} />
                    {effectiveMemberName && (
                      <span className="truncate" style={{ maxWidth: 160 }}>
                        → {effectiveMemberName}
                      </span>
                    )}
                  </span>
                  {blockedReason && <span className="picker-row-why">{blockedReason}</span>}
                </span>
              </PickerRow>
            );
          })}
        </div>
      )}

      {sections.map(({ group, profiles }) => (
        <div key={group.id}>
          <SectionLabel action={<span className="group-count">{profiles.length}</span>}>
            {group.name}
          </SectionLabel>
          {profiles.map((p) => {
            const selected = target
              ? target.kind === "profile" && target.id === p.meta.id
              : p.meta.id === value;
            const ping = tests[p.meta.id]?.ping;
            const why = selected ? undefined : blocked?.get(p.meta.id);
            const profileTarget: RouteTarget = { kind: "profile", id: p.meta.id };
            return (
              <PickerRow
                key={p.meta.id}
                selected={selected}
                disabled={why != null}
                onClick={() => onPick(p.meta.id, profileTarget)}
              >
                <span className="picker-row-text">
                  <span className="picker-row-name truncate" dir="auto">
                    {p.meta.remarks}
                  </span>
                  <ProfileMetaLine profile={p} active={selected} />
                  {why && <span className="picker-row-why">{why}</span>}
                </span>
                {ping != null && <Ping value={ping} />}
              </PickerRow>
            );
          })}
        </div>
      ))}
      {sections.length === 0 && choices.length === 0 && proxyGroups.length === 0 && (
        <div className="select-empty">{t("common.noMatches")}</div>
      )}
    </div>
  );
}

function PickerRow({
  selected,
  disabled,
  onClick,
  children,
}: {
  selected: boolean;
  disabled?: boolean;
  onClick: () => void;
  children: ReactNode;
}) {
  return (
    <button
      type="button"
      role="option"
      aria-selected={selected}
      disabled={disabled}
      className={`btn-reset picker-row${selected ? " selected" : ""}`}
      onClick={onClick}
    >
      {children}
      {selected && <Icon name="check_circle" className="picker-check" />}
    </button>
  );
}

export function ProfilePickerSheet({
  title,
  value = "",
  target,
  rootEngines,
  rootEnginesLoading = false,
  rootEnginesFailed = false,
  choices = [],
  only,
  blocked,
  onPick,
  onClose,
}: {
  title?: string;
  value?: string;
  target?: RouteTarget | null;
  rootEngines?: ReadonlySet<CoreEngine>;
  rootEnginesLoading?: boolean;
  rootEnginesFailed?: boolean;
  choices?: PickerChoice[];
  /** Offer just these profiles (e.g. the ones a chain may go through). */
  only?: ReadonlySet<string>;
  /** Profiles shown but not pickable, each with why (e.g. a core conflict). */
  blocked?: ReadonlyMap<string, string>;
  onPick: (value: string, target: RouteTarget) => void;
  onClose: () => void;
}) {
  const t = useT();
  const isWide = useIsWide();
  const ordered = useOrderedProfiles();
  const groups = useAppStore((s) => s.groups);
  const proxyGroups = useAppStore((s) => s.proxyGroups);
  const tests = useAppStore((s) => s.testResults);
  const [query, setQuery] = useState("");
  // Typing stays responsive while a long list filters behind it.
  const deferred = useDeferredValue(query);
  const sections = useMemo(
    () =>
      pickerSections(only ? ordered.filter((p) => only.has(p.meta.id)) : ordered, groups, deferred),
    [ordered, only, groups, deferred],
  );
  const shownChoices = deferred.trim()
    ? choices.filter((c) => fuzzyScore(c.label, deferred) > NO_MATCH)
    : choices;

  const shownProxyGroups = useMemo(() => {
    if (only) return [];
    if (!deferred.trim()) return proxyGroups;
    const q = deferred.toLowerCase();
    return proxyGroups.filter(
      (g) =>
        g.name.toLowerCase().includes(q) ||
        g.members.some((m) => m.identity.remarks?.toLowerCase().includes(q)),
    );
  }, [only, proxyGroups, deferred]);

  // Open on the current pick, which may sit hundreds of rows down. A callback
  // ref, because the list mounts only once the sheet has a place beside its host.
  const scrolled = useRef(false);
  const onListMounted = (el: HTMLDivElement | null) => {
    if (!el || scrolled.current) return;
    scrolled.current = true;
    // Only the sheet's body scrolls: scrollIntoView would also shift the
    // containers the sheet is positioned in.
    const row = el.querySelector<HTMLElement>('[aria-selected="true"]');
    const body = el.closest<HTMLElement>(".sheet-body");
    if (row && body)
      body.scrollTop = row.offsetTop - body.offsetTop - (body.clientHeight - row.offsetHeight) / 2;
  };

  return (
    <BesideSheet>
      <Sheet open full title={title ?? t("profilePicker.title")} onClose={onClose}>
        <div className="picker-search">
          <Icon name="search" />
          <input
            className="input"
            type="search"
            // A phone keyboard would cover the list the sheet just scrolled to.
            // biome-ignore lint/a11y/noAutofocus: on a desktop the filter is the way in
            autoFocus={isWide}
            value={query}
            placeholder={t("profiles.searchPlaceholder")}
            aria-label={t("profiles.searchPlaceholder")}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
        <div ref={onListMounted}>
          <ProfilePickerList
            sections={sections}
            choices={shownChoices}
            proxyGroups={shownProxyGroups}
            rootEngines={rootEngines}
            rootEnginesLoading={rootEnginesLoading}
            rootEnginesFailed={rootEnginesFailed}
            value={value}
            target={target}
            tests={tests}
            blocked={blocked}
            onPick={(nextVal, nextTarget) => {
              onPick(nextVal, nextTarget);
              onClose();
            }}
          />
        </div>
      </Sheet>
    </BesideSheet>
  );
}

/** The field showing the current pick; a profile is named apart from its namesakes. */
export function ProfilePickerTrigger({
  value = "",
  target,
  choices = [],
  deletedLabel,
  expanded,
  onClick,
}: {
  value?: string;
  target?: RouteTarget | null;
  choices?: PickerChoice[];
  /** What a value naming no existing profile reads as. */
  deletedLabel?: string;
  expanded: boolean;
  onClick: () => void;
}) {
  const t = useT();
  const labels = useProfileLabels();
  const proxyGroups = useAppStore((s) => s.proxyGroups);
  const choice = target
    ? choices.find(
        (c) =>
          (target.kind === "active" && (c.value === "proxy" || c.value === "active")) ||
          (target.kind === "direct" && c.value === "direct") ||
          (target.kind === "block" && c.value === "block"),
      )
    : choices.find((c) => c.value === value);
  const label = target
    ? target.kind === "profile"
      ? labels.get(target.id)
      : undefined
    : labels.get(value);
  const matchedGroup = target
    ? target.kind === "proxyGroup"
      ? proxyGroups.find((g) => g.id === target.id)
      : undefined
    : proxyGroups.find((g) => g.id === value || `group:${g.id}` === value);
  const name =
    choice?.label ??
    matchedGroup?.name ??
    label?.name ??
    deletedLabel ??
    t("profiles.label.deleted");
  const detail = matchedGroup
    ? [
        matchedGroup.mode === "autoLatency"
          ? t("proxyGroups.mode.auto")
          : t("proxyGroups.mode.manual"),
        t("proxyGroups.memberCount", { count: matchedGroup.members.length }),
      ].join(" · ")
    : label?.detail.join(" · ");
  return (
    <button
      type="button"
      className="select-trigger"
      aria-haspopup="dialog"
      aria-expanded={expanded}
      onClick={onClick}
    >
      <span className="select-value picker-trigger-value">
        <span
          className="picker-trigger-name"
          dir="auto"
          style={!choice && !label && !matchedGroup ? { color: "var(--warn)" } : undefined}
        >
          {name}
        </span>
        {detail && <MiddleEllipsis className="picker-trigger-detail" text={detail} />}
      </span>
      <Icon name="expand_more" className="select-arrow" />
    </button>
  );
}

export function ProfilePickerField({
  label,
  hint,
  title,
  value = "",
  target,
  choices,
  only,
  blocked,
  deletedLabel,
  onChange,
}: {
  label?: string;
  hint?: string;
  /** The sheet's title; defaults to the field label. */
  title?: string;
  value?: string;
  target?: RouteTarget | null;
  choices?: PickerChoice[];
  only?: ReadonlySet<string>;
  blocked?: ReadonlyMap<string, string>;
  deletedLabel?: string;
  onChange: (value: string, target: RouteTarget) => void;
}) {
  const [open, setOpen] = useState(false);
  return (
    <div className="field">
      {label && <div className="field-label">{label}</div>}
      <ProfilePickerTrigger
        value={value}
        target={target}
        choices={choices}
        deletedLabel={deletedLabel}
        expanded={open}
        onClick={() => setOpen(true)}
      />
      {hint && (
        <div className="hint" style={{ marginTop: 5 }}>
          {hint}
        </div>
      )}
      {open && (
        <ProfilePickerSheet
          title={title ?? label}
          value={value}
          target={target}
          choices={choices}
          only={only}
          blocked={blocked}
          onPick={onChange}
          onClose={() => setOpen(false)}
        />
      )}
    </div>
  );
}
