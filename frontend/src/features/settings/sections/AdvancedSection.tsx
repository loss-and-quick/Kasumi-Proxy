import { useState } from "react";
import { Card, Field, RowToggle, SectionLabel, Segmented } from "../../../components";
import {
  DEFAULT_CONNECTIVITY_CHECK_TIMEOUT_MS,
  DEFAULT_SPEED_TEST_TIMEOUT_MS,
  MAX_CONNECTIVITY_CHECK_TIMEOUT_MS,
  MAX_SPEED_TEST_TIMEOUT_MS,
  MIN_CONNECTIVITY_CHECK_TIMEOUT_MS,
  MIN_SPEED_TEST_TIMEOUT_MS,
} from "../../../generated/defaults";
import { useT } from "../../../i18n";
import type { AdvancedSettings } from "../../../lib/bridge";

export function AdvancedSection({
  settings,
  set,
}: {
  settings: AdvancedSettings;
  set: <K extends keyof AdvancedSettings>(key: K, value: AdvancedSettings[K]) => void;
}) {
  const t = useT();
  const probeSecs = Math.min(86_400, Math.max(10, settings.groupProbeIntervalSecs ?? 180));
  const isPreset = [30, 60, 180, 300, 600].includes(probeSecs);
  const [customProbe, setCustomProbe] = useState(!isPreset);

  return (
    <>
      <SectionLabel>{t("settings.advanced")}</SectionLabel>
      <Card style={{ padding: "4px 14px" }}>
        <RowToggle
          icon="speed"
          title={t("settings.connectivityCheck")}
          sub={t("settings.connectivityCheckSub")}
          on={settings.connectivityCheck ?? true}
          onChange={(value) => set("connectivityCheck", value)}
        />
      </Card>
      <Card style={{ padding: 14, marginTop: 12 }}>
        <Field
          commitOnBlur
          label={t("settings.delayTestUrl")}
          mono={false}
          value={settings.delayTestUrl ?? ""}
          placeholder={t("settings.delayTestUrlPh")}
          onChange={(value) => set("delayTestUrl", value)}
        />
        <Field
          commitOnBlur
          label={t("settings.pingConcurrency")}
          hint={t("settings.pingConcurrencySub")}
          value={settings.pingConcurrency ?? 3}
          type="number"
          onChange={(value) => set("pingConcurrency", Math.min(20, Math.max(1, Number(value))))}
        />
        <Field
          commitOnBlur
          label={t("settings.connectivityCheckTimeout")}
          hint={t("settings.connectivityCheckTimeoutSub")}
          value={settings.connectivityCheckTimeoutMs ?? DEFAULT_CONNECTIVITY_CHECK_TIMEOUT_MS}
          type="number"
          onChange={(value) =>
            set(
              "connectivityCheckTimeoutMs",
              Math.min(
                MAX_CONNECTIVITY_CHECK_TIMEOUT_MS,
                Math.max(MIN_CONNECTIVITY_CHECK_TIMEOUT_MS, Math.round(Number(value))),
              ),
            )
          }
        />
        <Field
          commitOnBlur
          label={t("settings.speedTestUrl")}
          mono={false}
          value={settings.speedTestUrl ?? ""}
          placeholder={t("settings.speedTestUrlPh")}
          onChange={(value) => set("speedTestUrl", value)}
        />
        <Field
          commitOnBlur
          label={t("settings.speedConcurrency")}
          hint={t("settings.speedConcurrencySub")}
          value={settings.speedConcurrency ?? 1}
          type="number"
          onChange={(value) => set("speedConcurrency", Math.min(5, Math.max(1, Number(value))))}
        />
        <Field
          commitOnBlur
          label={t("settings.speedTestTimeout")}
          hint={t("settings.speedTestTimeoutSub")}
          value={settings.speedTestTimeoutMs ?? DEFAULT_SPEED_TEST_TIMEOUT_MS}
          type="number"
          onChange={(value) =>
            set(
              "speedTestTimeoutMs",
              Math.min(
                MAX_SPEED_TEST_TIMEOUT_MS,
                Math.max(MIN_SPEED_TEST_TIMEOUT_MS, Math.round(Number(value))),
              ),
            )
          }
        />
      </Card>

      <SectionLabel>{t("settings.proxyGroups")}</SectionLabel>
      <Card style={{ padding: 14, marginTop: 4 }}>
        <Field
          commitOnBlur
          label={t("settings.groupMemberLimit")}
          hint={t("settings.groupMemberLimitSub")}
          value={Math.max(2, settings.groupMemberLimit ?? 256)}
          type="number"
          onChange={(value) => {
            const num = Number(value);
            const parsed = Number.isFinite(num) ? Math.round(num) : 256;
            set("groupMemberLimit", Math.max(2, parsed));
          }}
        />
        <div style={{ marginTop: 12 }}>
          <div className="field-label">{t("settings.groupProbeInterval")}</div>
          <Segmented
            ariaLabel={t("settings.groupProbeInterval")}
            value={customProbe ? "custom" : String(probeSecs)}
            onChange={(v) => {
              if (v === "custom") {
                setCustomProbe(true);
              } else {
                setCustomProbe(false);
                set("groupProbeIntervalSecs", Number(v));
              }
            }}
            options={[
              { value: "30", label: t("settings.groupProbeInterval.30s") },
              { value: "60", label: t("settings.groupProbeInterval.1m") },
              { value: "180", label: t("settings.groupProbeInterval.3m") },
              { value: "300", label: t("settings.groupProbeInterval.5m") },
              { value: "600", label: t("settings.groupProbeInterval.10m") },
              {
                value: "custom",
                label: t("settings.groupProbeInterval.custom", {
                  seconds: probeSecs,
                }),
              },
            ]}
          />
          {customProbe && (
            <div style={{ marginTop: 8 }}>
              <Field
                commitOnBlur
                label=""
                type="number"
                value={probeSecs}
                onChange={(value) => {
                  const num = Number(value);
                  const parsed = Number.isFinite(num) ? Math.round(num) : 180;
                  set("groupProbeIntervalSecs", Math.min(86_400, Math.max(10, parsed)));
                }}
              />
            </div>
          )}
          <div className="hint" style={{ marginTop: 6 }}>
            {t("settings.groupProbeIntervalSub")}
          </div>
        </div>
      </Card>
    </>
  );
}
