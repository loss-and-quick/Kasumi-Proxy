import { useEffect, useState } from "react";
import { Btn, confirm, Field, RowToggle, Segmented, Sheet } from "../../components";
import type {
  Route,
  RouteTarget,
  RoutingRule_Serialize as RoutingRule,
} from "../../generated/bindings";
import { useT } from "../../i18n";
import { getRuntimeBridgeMode } from "../../lib/ksu-webui";
import { useRouteEngines } from "../../lib/route-engines";
import { normalizeList, toText, uid } from "../../lib/utils";
import { useAppStore } from "../../store/useAppStore";
import { useProfileLabels } from "../profiles/labels";
import { ProfilePickerSheet, ProfilePickerTrigger } from "../profiles/ProfilePicker";
import { useTargetFallbackText } from "../routes/labels";

type Draft = {
  remarks: string;
  enabled: boolean;
  target: RouteTarget;
  domainText: string;
  ipText: string;
  port: string;
  network: "" | "tcp" | "udp" | "tcp,udp";
  protocolText: string;
  processText: string;
  packageText: string;
  sourceIpText: string;
};

function makeDraft(rule?: RoutingRule | null): Draft {
  const target: RouteTarget = rule?.target ?? { kind: "active" };
  return {
    remarks: rule?.remarks ?? "",
    enabled: rule?.enabled ?? true,
    target,
    domainText: toText(rule?.domain ?? undefined),
    ipText: toText(rule?.ip ?? undefined),
    port: rule?.port ?? "",
    network: rule?.network ?? "",
    protocolText: toText(rule?.protocol ?? undefined),
    processText: toText(rule?.process ?? undefined),
    packageText: toText(rule?.packageName ?? undefined),
    sourceIpText: toText(rule?.sourceIp ?? undefined),
  };
}

export function RoutingRuleSheet({
  open,
  rule,
  route,
  routes,
  onClose,
  onSave,
  onDelete,
}: {
  open: boolean;
  rule: RoutingRule | null;
  route?: Route;
  /** Every route sharing the edited block; omitted for a standalone rule. */
  routes?: Route[];
  onClose: () => void;
  onSave: (rule: RoutingRule) => void;
  onDelete: (id: string) => void;
}) {
  const t = useT();
  const [draft, setDraft] = useState<Draft>(makeDraft(rule));
  const [picking, setPicking] = useState(false);
  const hasProfiles = useAppStore((s) => s.profiles.length > 0 || s.proxyGroups.length > 0);
  const labels = useProfileLabels();
  const proxyGroups = useAppStore((s) => s.proxyGroups);
  const rootEngineState = useRouteEngines(
    routes ? routes.map((item) => item.id) : route ? [route.id] : undefined,
  );
  const rootEngines = rootEngineState.engines;
  const currentTarget = draft.target;
  const matchedGroup =
    currentTarget.kind === "proxyGroup"
      ? proxyGroups.find((g) => g.id === currentTarget.id)
      : undefined;
  const groupMismatch =
    matchedGroup &&
    rootEngines.size > 0 &&
    (rootEngines.size !== 1 || !rootEngines.has(matchedGroup.engine))
      ? rootEngines.size === 1
        ? t("profilePicker.engineMismatch", { engine: [...rootEngines][0] })
        : t("profilePicker.engineMismatchMixed")
      : null;
  const targetFallback = useTargetFallbackText()(currentTarget);
  // Built-in outbounds are one tap; a specific profile is picked from its own list.
  const outboundKind =
    draft.target.kind === "active"
      ? "proxy"
      : draft.target.kind === "direct"
        ? "direct"
        : draft.target.kind === "block"
          ? "block"
          : "profile";
  const isDesktop = getRuntimeBridgeMode() === "tauri";

  useEffect(() => {
    if (open) setDraft(makeDraft(rule));
  }, [open, rule]);

  // A rule needs something to match on: Xray refuses one without, and sing-box
  // would send every connection to its outbound.
  const hasCondition =
    [
      draft.domainText,
      draft.ipText,
      draft.protocolText,
      draft.processText,
      draft.packageText,
      draft.sourceIpText,
    ].some((text) => normalizeList(text)) ||
    !!draft.port.trim() ||
    !!draft.network;

  const save = () => {
    const domain = normalizeList(draft.domainText);
    const ip = normalizeList(draft.ipText);
    const protocol = normalizeList(draft.protocolText);
    const process = normalizeList(draft.processText);
    const packageName = normalizeList(draft.packageText);
    const sourceIp = normalizeList(draft.sourceIpText);
    const next: RoutingRule = {
      id: rule?.id ?? uid(),
      remarks: draft.remarks.trim() || t("routingSheet.defaultName"),
      enabled: draft.enabled,
      target: draft.target,
      ...(domain ? { domain } : {}),
      ...(ip ? { ip } : {}),
      ...(draft.port.trim() ? { port: draft.port.trim() } : {}),
      ...(draft.network ? { network: draft.network } : {}),
      ...(protocol ? { protocol } : {}),
      ...(process ? { process } : {}),
      ...(packageName ? { packageName } : {}),
      ...(sourceIp ? { sourceIp } : {}),
    };
    onSave(next);
    onClose();
  };

  return (
    <Sheet
      open={open}
      title={rule ? t("routingSheet.editTitle") : t("routingSheet.newTitle")}
      onClose={onClose}
      headRight={
        <Btn
          variant="filled"
          sm
          icon="check"
          onClick={save}
          disabled={
            !hasCondition ||
            groupMismatch != null ||
            rootEngineState.loading ||
            rootEngineState.failed
          }
        >
          {t("routingSheet.save")}
        </Btn>
      }
    >
      {rootEngineState.failed && (
        <div className="hint error" style={{ marginBottom: 10 }}>
          {t("overview.failed")}
        </div>
      )}
      {!hasCondition && (
        <div className="hint" style={{ marginBottom: 10 }}>
          {t("routingSheet.needCondition")}
        </div>
      )}
      <Field
        label={t("routingSheet.name")}
        value={draft.remarks}
        onChange={(value) => setDraft((current) => ({ ...current, remarks: value }))}
        mono={false}
      />
      <div className="field-label">{t("routingSheet.outbound")}</div>
      <Segmented
        ariaLabel={t("routingSheet.outbound")}
        value={outboundKind}
        onChange={(kind) => {
          // The segment stays where it was until a profile is actually picked.
          if (kind === "profile") {
            setPicking(true);
          } else {
            const nextTarget: RouteTarget =
              kind === "direct"
                ? { kind: "direct" }
                : kind === "block"
                  ? { kind: "block" }
                  : { kind: "active" };
            setDraft((current) => ({ ...current, target: nextTarget }));
          }
        }}
        options={[
          { value: "proxy", label: t("routingSheet.outbound.proxy") },
          { value: "direct", label: t("routingSheet.outbound.direct") },
          { value: "block", label: t("routingSheet.outbound.block") },
          {
            value: "profile",
            label: t("routingSheet.outbound.profiles"),
            disabled: !hasProfiles && outboundKind !== "profile",
          },
        ]}
      />
      {outboundKind === "profile" && (
        <div style={{ marginTop: 10 }}>
          <ProfilePickerTrigger
            target={draft.target}
            deletedLabel={t("routes.out.deleted")}
            expanded={picking}
            onClick={() => setPicking(true)}
          />
          {(currentTarget.kind === "profile" && !labels.has(currentTarget.id)) ||
          (currentTarget.kind === "proxyGroup" && !matchedGroup) ? (
            <div className="hint warn" style={{ marginTop: 6 }}>
              {t("routingSheet.outboundDeletedHint")}
            </div>
          ) : groupMismatch ? (
            <div className="hint error" style={{ marginTop: 6 }}>
              {groupMismatch}
            </div>
          ) : targetFallback ? (
            <div className="hint warn" style={{ marginTop: 6 }}>
              {targetFallback}
            </div>
          ) : (
            <div className="hint" style={{ marginTop: 6 }}>
              {t("routingSheet.outboundProfileHint")}
            </div>
          )}
        </div>
      )}
      <div style={{ height: 12 }} />
      <RowToggle
        icon="toggle_on"
        title={t("routingSheet.enabled")}
        on={draft.enabled}
        onChange={(value) => setDraft((current) => ({ ...current, enabled: value }))}
      />
      <div style={{ height: 12 }} />
      <Field
        area
        label={t("routingSheet.domains")}
        value={draft.domainText}
        onChange={(value) => setDraft((current) => ({ ...current, domainText: value }))}
        placeholder={t("routingSheet.domainsPh")}
        hint={t("routingSheet.listHint")}
      />
      <Field
        area
        label={t("routingSheet.ips")}
        value={draft.ipText}
        onChange={(value) => setDraft((current) => ({ ...current, ipText: value }))}
        placeholder={t("routingSheet.ipsPh")}
        hint={t("routingSheet.listHint")}
      />
      <Field
        label={t("routingSheet.port")}
        value={draft.port}
        onChange={(value) => setDraft((current) => ({ ...current, port: value }))}
        placeholder={t("routingSheet.portPh")}
        mono={false}
      />
      <div className="field-label">{t("routingSheet.network")}</div>
      <Segmented
        ariaLabel={t("routingSheet.network")}
        value={draft.network}
        onChange={(v) => setDraft((current) => ({ ...current, network: v }))}
        options={[
          { value: "", label: t("routingSheet.network.any") },
          { value: "tcp", label: "TCP" },
          { value: "udp", label: "UDP" },
          { value: "tcp,udp", label: "TCP+UDP" },
        ]}
      />
      <div style={{ height: 12 }} />
      <Field
        area
        label={t("routingSheet.protocols")}
        value={draft.protocolText}
        onChange={(value) => setDraft((current) => ({ ...current, protocolText: value }))}
        placeholder={t("routingSheet.protocolsPh")}
        hint={t("routingSheet.protocolsHint")}
      />
      <Field
        area
        label={t("routingSheet.processes")}
        value={draft.processText}
        onChange={(value) => setDraft((current) => ({ ...current, processText: value }))}
        placeholder={t("routingSheet.processesPh")}
        hint={t("routingSheet.processesHint")}
      />
      {/* Android package names match nothing on a desktop; a rule that already
          names some (imported from the phone) still shows them. */}
      {(!isDesktop || draft.packageText.trim() !== "") && (
        <Field
          area
          label={t("routingSheet.packages")}
          value={draft.packageText}
          onChange={(value) => setDraft((current) => ({ ...current, packageText: value }))}
          placeholder={t("routingSheet.packagesPh")}
          hint={t("routingSheet.packagesHint")}
        />
      )}
      <Field
        area
        label={t("routingSheet.sourceIps")}
        value={draft.sourceIpText}
        onChange={(value) => setDraft((current) => ({ ...current, sourceIpText: value }))}
        placeholder={t("routingSheet.sourceIpsPh")}
        hint={t("routingSheet.sourceIpsHint")}
      />
      {picking && (
        <ProfilePickerSheet
          target={draft.target}
          rootEngines={rootEngines}
          rootEnginesLoading={rootEngineState.loading}
          rootEnginesFailed={rootEngineState.failed}
          onPick={(_, target) => setDraft((current) => ({ ...current, target }))}
          onClose={() => setPicking(false)}
        />
      )}
      {rule && (
        <div style={{ marginTop: 16 }}>
          <Btn
            variant="error"
            icon="delete"
            onClick={async () => {
              const ok = await confirm({
                title: t("confirm.ruleDelete.title"),
                body: rule.remarks || undefined,
                confirmLabel: t("routingSheet.delete"),
              });
              if (!ok) return;
              onDelete(rule.id);
              onClose();
            }}
          >
            {t("routingSheet.delete")}
          </Btn>
        </div>
      )}
    </Sheet>
  );
}
