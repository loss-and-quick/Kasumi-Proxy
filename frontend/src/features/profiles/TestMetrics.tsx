import { type ReactNode, useEffect, useRef } from "react";
import { Icon, Ping, Speed, Spinner } from "../../components";
import type { TestKind } from "../../generated/bindings";
import { useFormatters, useT } from "../../i18n";
import { useMinuteNow } from "../../lib/useMinuteNow";
import { useAppStore } from "../../store/useAppStore";

type Translate = ReturnType<typeof useT>;
type FormatNumber = ReturnType<typeof useFormatters>["formatNumber"];

/** "now" / "5m ago" / "2h ago", from the shared minute clock and the locale's
 *  own time strings. A future timestamp (clock skew) clamps to "now" instead
 *  of rendering a negative age. */
function formatAge(
  now: number,
  measuredAt: number,
  t: Translate,
  formatNumber: FormatNumber,
): string {
  const sec = Math.max(0, Math.floor((now - measuredAt) / 1000));
  if (sec < 60) return t("time.now");
  const min = Math.floor(sec / 60);
  if (min < 60) return t("time.ago", { n: formatNumber(min), unit: t("time.unit.m") });
  const hr = Math.floor(min / 60);
  return t("time.ago", { n: formatNumber(hr), unit: t("time.unit.h") });
}

/**
 * One profile's stored diagnostics (ping / speed), shared by the profile row and
 * the proxy-group member row. Runtime core health is deliberately not part of it:
 * a group's member can be unhealthy in the running core while its last test
 * result is fine, or the group can be stopped and still have results.
 *
 * Each metric keeps its own measurement time, so a speed test never resets the
 * ping's age (and vice versa); the age is shown for fresh and restored results
 * alike. A missing metric renders no line at all rather than an empty one.
 */
export function ProfileTestMetrics({
  profileId,
  onShowTestLog,
  hideWhenEmpty,
  label,
  className,
  align = "end",
  layout = "stack",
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
  /** `stack` gives each metric its own line (profile rows); `inline` keeps them
   *  on one wrapping line (compact contexts such as group members). */
  layout?: "stack" | "inline";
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
  const { formatNumber } = useFormatters();
  const now = useMinuteNow();
  const pingAge =
    test?.pingMeasuredAt != null ? formatAge(now, test.pingMeasuredAt, t, formatNumber) : null;
  const speedAge =
    test?.speedMeasuredAt != null ? formatAge(now, test.speedMeasuredAt, t, formatNumber) : null;
  // Unknown attribution (a legacy stored result) opens nothing: guessing would
  // show another check's log.
  const pingLogKind = test?.pingKind ?? null;

  const hasPing = isPinging || test?.ping != null;
  const hasSpeed = isSpeedTesting || test?.speed != null;
  if (hideWhenEmpty && !hasPing && !hasSpeed) return null;

  const inline = layout === "inline";
  const metricStyle = {
    display: "flex",
    flexDirection: inline ? "row" : "column",
    alignItems: inline ? "center" : align === "start" ? "flex-start" : "flex-end",
    gap: inline ? 4 : 0,
    minWidth: 0,
  } as const;
  return (
    <div
      className={className}
      style={{
        display: "flex",
        flexDirection: inline ? "row" : "column",
        flexWrap: inline ? "wrap" : undefined,
        alignItems: inline ? "center" : align === "start" ? "flex-start" : "flex-end",
        justifyContent: inline ? (align === "start" ? "flex-start" : "flex-end") : undefined,
        gap: inline ? 6 : 2,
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
      {hasPing && (
        <div style={metricStyle}>
          {isPinging ? (
            <Spinner />
          ) : (
            <ErrTrigger
              value={test?.ping ?? null}
              title={t("testlog.open")}
              onShow={onShowTestLog && pingLogKind ? () => onShowTestLog(pingLogKind) : undefined}
            >
              <Ping value={test?.ping ?? null} animate={pingJustFinished} />
            </ErrTrigger>
          )}
          {!isPinging && pingAge && (
            <MetricAge
              text={pingAge}
              title={test?.pingRestored ? t("profiles.ping.storedResult") : undefined}
            />
          )}
          {/* A restored failure from before the check kind was recorded has
              no attribution, so the value itself stays inert. The Real Ping
              log is retained independently of that value, so offer it as a
              separately labeled lookup instead of guessing the origin. A
              fresh failure is not offered: its own run is the latest log. */}
          {!isPinging &&
            onShowTestLog &&
            !pingLogKind &&
            test?.pingRestored &&
            test.ping != null &&
            test.ping < 0 && (
              <button
                type="button"
                className="btn-reset"
                onClick={() => onShowTestLog("realPing")}
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: 3,
                  fontSize: 11,
                  color: "var(--on-surface-variant)",
                  textDecoration: "underline",
                  textUnderlineOffset: 2,
                }}
              >
                <Icon name="description" style={{ fontSize: 12 }} />
                {t("testlog.realPingLookup")}
              </button>
            )}
        </div>
      )}
      {hasSpeed && (
        <div style={metricStyle}>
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
          {!isSpeedTesting && speedAge && (
            <MetricAge
              text={speedAge}
              title={test?.speedRestored ? t("profiles.ping.storedResult") : undefined}
            />
          )}
        </div>
      )}
    </div>
  );
}

function MetricAge({ text, title }: { text: string; title?: string }) {
  return (
    <span
      title={title}
      style={{
        fontSize: 11,
        color: "var(--on-surface-variant)",
        opacity: 0.8,
        whiteSpace: "nowrap",
      }}
    >
      {text}
    </span>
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
