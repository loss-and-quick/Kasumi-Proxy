import type { ReactNode } from "react";
import { Card, EmojiLead, EngineTag, Icon, ProtoTag, RowActions } from "../../components";
import type { Profile, TestKind } from "../../generated/bindings";
import { useT } from "../../i18n";
import { coreConflictText } from "../../lib/core-conflict";
import {
  isProviderCustom,
  profileEndpointLabel,
  profileNetwork,
  profileSecurity,
} from "../../lib/profile-utils";
import { useAppStore } from "../../store/useAppStore";
import { ProfileTestMetrics } from "./TestMetrics";

export function ProfileRow({
  profile,
  active,
  bulkMode,
  selected,
  onToggleSelected,
  onUse,
  onEdit,
  onMore,
  onShowTestLog,
}: {
  profile: Profile;
  active: boolean;
  bulkMode: boolean;
  selected: boolean;
  onToggleSelected: () => void;
  onUse: () => void;
  onEdit: () => void;
  onMore: () => void;
  onShowTestLog: (kind: TestKind) => void;
}) {
  // Backend-resolved core (the `resolveCores` reply cached in the store);
  // undefined until the first resolution lands, which just hides the tag.
  const engine = useAppStore((s) => s.coreResolutions[profile.meta.id]?.resolved);
  const t = useT();
  const conflict = useAppStore((s) => s.coreResolutions[profile.meta.id]?.conflict);
  const conflictText = conflict ? coreConflictText(t, conflict) : "";

  return (
    <Card
      className="flat"
      style={{
        padding: 0,
        overflow: "hidden",
        display: "flex",
        alignItems: "stretch",
        border: "1px solid oklch(1 0 0 / 0.04)",
        background: active
          ? "var(--primary-container)"
          : selected
            ? "var(--sc)"
            : "var(--sc-lowest)",
        transition: "background 0.2s",
      }}
    >
      {bulkMode && (
        <button
          type="button"
          className="icon-btn sm"
          style={{ borderRadius: 0, width: 44, borderRight: "1px solid oklch(1 0 0 / 0.05)" }}
          onClick={onToggleSelected}
          title={t("profiles.row.select")}
        >
          <Icon
            name={selected ? "check_box" : "check_box_outline_blank"}
            style={{ fontSize: 20 }}
          />
        </button>
      )}
      <button
        type="button"
        className="btn-reset"
        onClick={bulkMode ? onToggleSelected : onUse}
        style={{
          display: "flex",
          alignItems: "center",
          flex: 1,
          gap: 12,
          minWidth: 0,
          padding: "12px 4px 12px 14px",
        }}
      >
        <div
          style={{
            width: 4,
            alignSelf: "stretch",
            borderRadius: 3,
            background: active ? "var(--primary)" : "transparent",
            flex: "0 0 auto",
          }}
        />
        <div style={{ flex: 1, minWidth: 0 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <span
              className="truncate"
              style={{
                fontSize: 14.5,
                fontWeight: 600,
                color: active ? "var(--on-primary-container)" : "var(--on-surface)",
              }}
            >
              <EmojiLead text={profile.meta.remarks} />
            </span>
            {active && (
              <Icon
                name="check_circle"
                style={{ fontSize: 16, color: "var(--primary)", flex: "0 0 auto" }}
              />
            )}
          </div>
          <ProfileMetaLine profile={profile} active={active}>
            {engine === "sing-box" && <EngineTag engine={engine} />}
          </ProfileMetaLine>
          {conflictText && (
            <div className="hint error" style={{ marginTop: 4 }}>
              {conflictText}
            </div>
          )}
        </div>
      </button>
      {/* The metrics sit outside the "use profile" button so an `err` can be its own
          button (opening the test-core log) without nesting interactive elements. */}
      <div
        style={{
          display: "flex",
          flexDirection: "column",
          alignItems: "flex-end",
          justifyContent: "center",
          flex: "0 0 auto",
          textAlign: "right",
          padding: "0 8px",
        }}
      >
        <ProfileTestMetrics
          profileId={profile.meta.id}
          layout="stack"
          onShowTestLog={onShowTestLog}
        />
      </div>
      {!bulkMode && (
        <RowActions
          onEdit={onEdit}
          onMore={onMore}
          editLabel={t("profiles.row.edit")}
          moreLabel={t("profiles.row.more")}
        />
      )}
    </Card>
  );
}

/** The line under a profile's name: protocol, host:port and transport. */
export function ProfileMetaLine({
  profile,
  active,
  children,
}: {
  profile: Profile;
  active?: boolean;
  /** Extra tags after the protocol. */
  children?: ReactNode;
}) {
  const t = useT();
  return (
    <div style={{ display: "flex", alignItems: "center", gap: 7, marginTop: 6 }}>
      <ProtoTag protocol={profile.protocol} />
      {isProviderCustom(profile) && (
        <span
          className="tag tag-json"
          title={t("profiles.row.jsonHint")}
          style={active ? { color: "var(--on-primary-container-variant)" } : undefined}
        >
          {t("profiles.row.json")}
        </span>
      )}
      {children}
      <span
        className="mono truncate"
        dir="ltr"
        style={{
          fontSize: 11.5,
          color: active ? "var(--on-primary-container-variant)" : "var(--on-surface-variant)",
          flex: 1,
        }}
      >
        {profileEndpointLabel(profile)}
      </span>
      <span
        style={{
          fontSize: 10.5,
          fontWeight: 600,
          color: "var(--on-surface-faint)",
          textTransform: "uppercase",
          flex: "0 0 auto",
        }}
      >
        {profileNetwork(profile)}
        {profileSecurity(profile) !== "none" ? ` · ${profileSecurity(profile)}` : ""}
      </span>
    </div>
  );
}
