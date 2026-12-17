import { type ReactNode, useEffect, useRef } from "react";
import { Ping, Speed, Spinner } from "../../components";
import type { TestKind } from "../../generated/bindings";
import { useT } from "../../i18n";
import { useMinuteNow } from "../../lib/useMinuteNow";
import { useAppStore } from "../../store/useAppStore";

/**
 * One profile's stored diagnostics (ping / speed), shared by the profile row and
 * the proxy-group member row. Runtime core health is deliberately not part of it:
 * a group's member can be unhealthy in the running core while its last test
 * result is fine, or the group can be stopped and still have results.
 */
export function ProfileTestMetrics({
  profileId,
  onShowTestLog,
  hideWhenEmpty,
  label,
  className,
  align = "end",
}: {
  profileId: string;
  /** Makes a failed metric open its test log; without it the value is inert. */
  onShowTestLog?: (kind: TestKind) => void;
  /** Render nothing until there is a result or a test is running. */
  hideWhenEmpty?: boolean;
  /** A leading caption, so a test result is not mistaken for core health. */
  label?: string;
  className?: string;
  align?: "start" | "end";
}) {
  const isPinging = useAppStore((s) => s.pinging.has(profileId));
  const isSpeedTesting = useAppStore((s) => s.speedTesting.has(profileId));
  const test = useAppStore((s) => s.testResults[profileId]);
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
  const t = useT();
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

  const hasResult = isPinging || isSpeedTesting || test?.ping != null || test?.speed != null;
  if (hideWhenEmpty && !hasResult) return null;

  return (
    <div
      className={className}
      style={{
        display: "flex",
        alignItems: "center",
        justifyContent: align === "start" ? "flex-start" : "flex-end",
        gap: 4,
        minWidth: 0,
      }}
    >
      {label && (
        <span
          style={{
            fontSize: 11,
            fontWeight: 600,
            color: "var(--on-surface-faint)",
            flex: "0 0 auto",
            textTransform: "uppercase",
            letterSpacing: 0.4,
          }}
        >
          {label}
        </span>
      )}
      {isPinging ? (
        <Spinner />
      ) : (
        <ErrTrigger
          value={test?.ping ?? null}
          title={t("testlog.open")}
          onShow={onShowTestLog ? () => onShowTestLog("realPing") : undefined}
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
              onShow={onShowTestLog ? () => onShowTestLog("speed") : undefined}
            >
              <Speed value={test?.speed ?? null} animate={speedJustFinished} />
            </ErrTrigger>
          )}
        </div>
      )}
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
  onShow?: () => void;
  children: ReactNode;
}) {
  if (value == null || value >= 0 || !onShow) return <>{children}</>;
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
