import { type ReactNode, useEffect, useRef } from "react";
import { Card, EmojiLead, EngineTag, Icon, Ping, ProtoTag, Speed, Spinner } from "../../components";
import type { Profile, TestKind } from "../../generated/bindings";
import { useT } from "../../i18n";
import { coreConflictText } from "../../lib/core-conflict";
import {
  isProviderCustom,
  profileEndpointLabel,
  profileNetwork,
  profileSecurity,
} from "../../lib/profile-utils";
import { useMinuteNow } from "../../lib/useMinuteNow";
import { useAppStore } from "../../store/useAppStore";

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
  const isPinging = useAppStore((s) => s.pinging.has(profile.meta.id));
  const isSpeedTesting = useAppStore((s) => s.speedTesting.has(profile.meta.id));
  const test = useAppStore((s) => s.testResults[profile.meta.id]);
  // Pop the value in only when a test just finished (spinner → value), not on
  // every list mount — so opening the screen doesn't flash every row's metric.
  const wasPinging = useRef(isPinging);
  const wasSpeedTesting = useRef(isSpeedTesting);
  const pingJustFinished = wasPinging.current && !isPinging;
  const speedJustFinished = wasSpeedTesting.current && !isSpeedTesting;
  useEffect(() => {
    wasPinging.current = isPinging;
    wasSpeedTesting.current = isSpeedTesting;
  });
  // Backend-resolved core (the `resolveCores` reply cached in the store);
  // undefined until the first resolution lands, which just hides the tag.
  const engine = useAppStore((s) => s.coreResolutions[profile.meta.id]?.resolved);
  const t = useT();
  const conflict = useAppStore((s) => s.coreResolutions[profile.meta.id]?.conflict);
  const conflictText = conflict ? coreConflictText(t, conflict) : "";
  const now = useMinuteNow();
  const restoredAge =
    test?.pingRestored && test.pingMeasuredAt != null
      ? (() => {
          const sec = Math.floor((now - test.pingMeasuredAt) / 1000);
          if (sec < 60) return t("time.now");
          const min = Math.floor(sec / 60);
          if (min < 60) return t("time.ago", { n: min, unit: t("time.unit.m") });
          const hr = Math.floor(min / 60);
          return t("time.ago", { n: hr, unit: t("time.unit.h") });
        })()
      : null;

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
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "flex-end",
            gap: 4,
          }}
        >
          {isPinging ? (
            <Spinner />
          ) : (
            <ErrTrigger
              value={test?.ping ?? null}
              title={t("testlog.open")}
              onShow={() => onShowTestLog("realPing")}
            >
              <Ping value={test?.ping ?? null} animate={pingJustFinished} />
            </ErrTrigger>
          )}
          {!isPinging && restoredAge && (
            <span
              title={t("profiles.ping.storedResult")}
              style={{
                fontSize: 11,
                color: "var(--on-surface-variant)",
                opacity: 0.8,
                whiteSpace: "nowrap",
              }}
            >
              {restoredAge}
            </span>
          )}
          {(isSpeedTesting || test?.speed != null) && (
            <div style={{ marginTop: 2 }}>
              {isSpeedTesting ? (
                <Spinner />
              ) : (
                <ErrTrigger
                  value={test?.speed ?? null}
                  title={t("testlog.open")}
                  onShow={() => onShowTestLog("speed")}
                >
                  <Speed value={test?.speed ?? null} animate={speedJustFinished} />
                </ErrTrigger>
              )}
            </div>
          )}
        </div>
      </div>
      {!bulkMode && (
        <div
          style={{
            display: "flex",
            flexDirection: "column",
            borderLeft: "1px solid oklch(1 0 0 / 0.05)",
          }}
        >
          <button
            type="button"
            className="icon-btn sm"
            style={{ borderRadius: 0, flex: 1, width: 44 }}
            onClick={onEdit}
            title={t("profiles.row.edit")}
          >
            <Icon name="edit" style={{ fontSize: 19 }} />
          </button>
          <button
            type="button"
            className="icon-btn sm"
            style={{
              borderRadius: 0,
              flex: 1,
              width: 44,
              borderTop: "1px solid oklch(1 0 0 / 0.05)",
            }}
            onClick={onMore}
            title={t("profiles.row.more")}
          >
            <Icon name="more_vert" style={{ fontSize: 19 }} />
          </button>
        </div>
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

/** Makes an `err` metric tappable (→ its test log); a passing value renders inert. */
function ErrTrigger({
  value,
  title,
  onShow,
  children,
}: {
  value: number | null;
  title: string;
  onShow: () => void;
  children: ReactNode;
}) {
  if (value == null || value >= 0) return <>{children}</>;
  return (
    <button
      type="button"
      className="btn-reset"
      title={title}
      onClick={onShow}
      style={{
        cursor: "pointer",
        textDecoration: "underline",
        textUnderlineOffset: 2,
        font: "inherit",
      }}
    >
      {children}
    </button>
  );
}
