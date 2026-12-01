import type { ReactNode, RefObject } from "react";
import { EmptyHint, Icon, SectionLabel } from "../../components";
import type { Group, Profile, ProxyGroup, TestKind } from "../../generated/bindings";
import { useT } from "../../i18n";
import { ProfileRow } from "./ProfileRow";
import { ProxyGroupRow } from "./ProxyGroupRow";

export function ProfilesList({
  scrollRef,
  targetRowRef,
  targetId,
  highlightId,
  groups,
  byGroup,
  proxyGroups = [],
  activeId,
  bulkMode,
  selected,
  emptyText,
  empty,
  onActivate,
  onEditProxyGroup,
  onMoreProxyGroup,
  onCreateProxyGroup,
  onToggleSelected,
  onToggleGroup,
  onUse,
  onEdit,
  onMore,
  onShowTestLog,
}: {
  scrollRef?: RefObject<HTMLDivElement | null>;
  targetRowRef?: RefObject<HTMLDivElement | null>;
  targetId?: string | null;
  highlightId?: string | null;
  groups: Group[];
  byGroup: Record<string, Profile[]>;
  proxyGroups?: ProxyGroup[];
  activeId: string | null;
  bulkMode: boolean;
  selected: Record<string, boolean>;
  emptyText: string;
  /** Shown instead of the "no matches" hint when there is nothing to list at all. */
  empty?: ReactNode;
  /** Activate a group on row tap. Omitted on folder tabs, so the section is hidden. */
  onActivate?: (group: ProxyGroup) => void;
  onEditProxyGroup?: (group: ProxyGroup) => void;
  onMoreProxyGroup?: (group: ProxyGroup) => void;
  onCreateProxyGroup?: () => void;
  onToggleSelected: (id: string) => void;
  /** Select (or clear) every listed profile of one group. */
  onToggleGroup: (ids: string[], on: boolean) => void;
  onUse: (id: string) => void;
  onEdit: (id: string) => void;
  onMore: (profile: Profile) => void;
  onShowTestLog: (profile: Profile, kind: TestKind) => void;
}) {
  const t = useT();
  return (
    <div ref={scrollRef} className="scroll with-fab" style={{ paddingTop: 0 }}>
      {/* Proxy Groups Section. Groups are global, so the section only shows on the
          "All" tab, which is the only place onCreateProxyGroup is passed. */}
      {onCreateProxyGroup && !bulkMode && (
        <div style={{ marginBottom: 12 }}>
          <SectionLabel
            action={
              onCreateProxyGroup ? (
                <button
                  type="button"
                  className="btn-reset"
                  onClick={onCreateProxyGroup}
                  title={t("proxyGroups.create")}
                  style={{
                    display: "inline-flex",
                    alignItems: "center",
                    gap: 4,
                    fontSize: 12.5,
                    fontWeight: 600,
                    color: "var(--primary)",
                    cursor: "pointer",
                  }}
                >
                  <Icon name="add" style={{ fontSize: 16 }} />
                  <span>{t("proxyGroups.create")}</span>
                </button>
              ) : undefined
            }
          >
            {t("proxyGroups.title")}
          </SectionLabel>

          {proxyGroups.length === 0 ? (
            <div
              style={{
                padding: "12px 14px",
                borderRadius: 8,
                background: "var(--sc-lowest)",
                border: "1px dashed oklch(1 0 0 / 0.08)",
                fontSize: 12.5,
                color: "var(--on-surface-variant)",
                lineHeight: 1.4,
              }}
            >
              <div style={{ fontWeight: 600, color: "var(--on-surface)", marginBottom: 4 }}>
                {t("proxyGroups.emptyTitle")}
              </div>
              {t("proxyGroups.emptyHint")}
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              {proxyGroups.map((group) => (
                <ProxyGroupRow
                  key={group.id}
                  group={group}
                  onUse={() => onActivate?.(group)}
                  onEdit={onEditProxyGroup ? () => onEditProxyGroup(group) : undefined}
                  onMore={() => onMoreProxyGroup?.(group)}
                />
              ))}
            </div>
          )}
        </div>
      )}

      {groups.length === 0 && (empty ?? <EmptyHint icon="search_off" text={emptyText} />)}
      {groups.map((group) => {
        const ids = byGroup[group.id].map((p) => p.meta.id);
        const picked = ids.filter((id) => selected[id]).length;
        const all = picked === ids.length;
        return (
          <div key={group.id}>
            <SectionLabel
              action={
                bulkMode ? (
                  <button
                    type="button"
                    className="btn-reset group-select"
                    aria-pressed={all}
                    title={all ? t("profiles.bulkGroupNone") : t("profiles.bulkGroupAll")}
                    onClick={() => onToggleGroup(ids, !all)}
                  >
                    <span className="group-count">
                      {picked ? `${picked}/${ids.length}` : ids.length}
                    </span>
                    <Icon
                      name={all ? "check_box" : "check_box_outline_blank"}
                      style={{
                        fontSize: 20,
                        color: picked ? "var(--primary)" : undefined,
                      }}
                    />
                  </button>
                ) : (
                  <span className="group-count">{ids.length}</span>
                )
              }
            >
              {group.name}
            </SectionLabel>
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              {byGroup[group.id].map((profile) => {
                const isTarget = profile.meta.id === targetId;
                const isHighlighted = profile.meta.id === highlightId;
                return (
                  <div
                    key={profile.meta.id}
                    ref={isTarget ? targetRowRef : undefined}
                    data-profile-id={profile.meta.id}
                    style={{ position: "relative" }}
                  >
                    <ProfileRow
                      profile={profile}
                      active={profile.meta.id === activeId}
                      bulkMode={bulkMode}
                      selected={!!selected[profile.meta.id]}
                      onToggleSelected={() => onToggleSelected(profile.meta.id)}
                      onUse={() => onUse(profile.meta.id)}
                      onEdit={() => onEdit(profile.meta.id)}
                      onMore={() => onMore(profile)}
                      onShowTestLog={(kind) => onShowTestLog(profile, kind)}
                    />
                    {isHighlighted && (
                      <div className="profile-locate-feedback" aria-hidden="true" />
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        );
      })}
      <div style={{ height: 10 }} />
    </div>
  );
}
