import { useEffect, useRef, useState } from "react";
import { Btn, confirm, Field, Icon, RowToggle, Segmented, Sheet } from "../../components";
import type { RouteTarget, RoutingRule } from "../../generated/bindings";
import { useT } from "../../i18n";
import { getRuntimeBridgeMode } from "../../lib/ksu-webui";
import { normalizeList, toText, uid } from "../../lib/utils";
import { useAppStore } from "../../store/useAppStore";
import { useProfileLabels } from "../profiles/labels";
import { ProfilePickerSheet, ProfilePickerTrigger } from "../profiles/ProfilePicker";
import { proxyGroupIdFromTag, activeEngine as resolveActiveEngine } from "../proxy-groups/labels";
import { TargetPickerSheet } from "../proxy-groups/TargetPickerSheet";
import { useTargetFallbackText } from "../routes/labels";

type Draft = {
  remarks: string;
  enabled: boolean;
  outboundTag: string;
  /** The destination KEPT AS ITS KIND: a profile literally named `active` or
   *  `group:foo` must never be reconstructed from the legacy string field,
   *  where its kind would be lost. The backend projects the legacy tag. */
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

/** Decode a legacy outbound tag the way the backend resolves it (a stored
 *  profile id wins over the reserved group encoding), for rules saved before
 *  typed targets existed. An explicit typed target is never reinterpreted. */
function legacyDraftTarget(tag: string, profileIds: ReadonlySet<string>): RouteTarget {
  const trimmed = tag.trim();
  if (trimmed === "direct") return { kind: "direct" };
  if (trimmed === "block") return { kind: "block" };
  if (trimmed === "" || trimmed === "proxy" || trimmed === "active") return { kind: "active" };
  if (profileIds.has(trimmed)) return { kind: "profile", id: trimmed };
  const groupId = proxyGroupIdFromTag(trimmed);
  return groupId ? { kind: "proxyGroup", id: groupId } : { kind: "profile", id: trimmed };
}

/** The sheet's draft for a rule. Exported for the target-preservation tests. */
export function makeDraft(
  rule?: RoutingRule | null,
  profileIds: ReadonlySet<string> = new Set(),
): Draft {
  const target = rule?.target ?? legacyDraftTarget(rule?.outboundTag ?? "proxy", profileIds);
  return {
    remarks: rule?.remarks ?? "",
    enabled: rule?.enabled ?? true,
    // The picker reads the legacy field; a group target keeps the stored
    // projection there (unused by its picker), everything else projects from
    // the typed kind — never the other way round.
    outboundTag:
      target.kind === "profile"
        ? target.id
        : target.kind === "active"
          ? "proxy"
          : target.kind === "direct" || target.kind === "block"
            ? target.kind
            : (rule?.outboundTag ?? ""),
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

/**
 * The destination a save writes, always explicit: every kind (including the
 * proxy/direct/block builtins and a plain profile) is sent as the typed
 * target, so switching a group destination to a profile replaces the target
 * atomically in the same upsert instead of omitting it and merging over the
 * old group target. The legacy tag rides empty; the backend projects it.
 */
export function ruleTargetForDraft(draft: { target: RouteTarget }): RouteTarget {
  return draft.target;
}

export function RoutingRuleSheet({
  open,
  locked = false,
  conflict,
  rule,
  onClose,
  onSave,
  onDelete,
}: {
  open: boolean;
  /** A save/delete for this sheet is in flight: the draft is frozen until it settles. */
  locked?: boolean;
  /** A definite revision conflict: the operator reconciles explicitly
   *  (reload the canonical rule, or overwrite it with this draft). */
  conflict?: {
    canonical: RoutingRule | null;
    onReload: (() => void) | null;
    onOverwrite: (() => void) | null;
  } | null;
  rule: RoutingRule | null;
  onClose: () => void;
  onSave: (rule: RoutingRule) => void;
  onDelete: (id: string) => void;
}) {
  const profiles = useAppStore((s) => s.profiles);
  const [draft, setDraft] = useState<Draft>(() =>
    makeDraft(rule, new Set(profiles.map((p) => p.meta.id))),
  );
  const [picking, setPicking] = useState(false);
  const [pickingGroup, setPickingGroup] = useState(false);
  const hasProfiles = profiles.length > 0;
  const proxyGroups = useAppStore((s) => s.proxyGroups) ?? [];
  const activeId = useAppStore((s) => s.activeId);
  const activeTarget = useAppStore((s) => s.activeTarget);
  const resolutions = useAppStore((s) => s.coreResolutions);
  const serviceEngine = useAppStore((s) => s.service.engine);
  const labels = useProfileLabels();
  const targetFallback = useTargetFallbackText()(draft.target);
  // The segment reads the typed kind directly — reconstructing it from the
  // legacy string would lose a profile literally named `active`/`direct`.
  const outboundKind =
    draft.target.kind === "active"
      ? "proxy"
      : draft.target.kind === "direct"
        ? "direct"
        : draft.target.kind === "block"
          ? "block"
          : draft.target.kind;
  const targetGroupId = draft.target.kind === "proxyGroup" ? draft.target.id : null;
  const targetGroup = targetGroupId ? proxyGroups.find((g) => g.id === targetGroupId) : undefined;
  const activeEngine = resolveActiveEngine({
    activeId,
    activeTarget,
    proxyGroups,
    resolutions,
    serviceEngine,
  });
  const groupEngineMismatch =
    targetGroup && activeEngine != null && targetGroup.engine !== activeEngine;
  const t = useT();
  const isDesktop = getRuntimeBridgeMode() === "tauri";

  // Rule drafts seed from the profile ids at open time only; a profiles
  // change while the sheet is up must not reset the user's edits.
  const profileIdsRef = useRef(new Set<string>());
  profileIdsRef.current = new Set(profiles.map((p) => p.meta.id));
  useEffect(() => {
    if (open) setDraft(makeDraft(rule, profileIdsRef.current));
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
    if (locked) return;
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
      // The typed target is always explicit (see ruleTargetForDraft); the
      // legacy tag rides empty and the backend projects it from the target.
      outboundTag: "",
      target: ruleTargetForDraft(draft),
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
  };

  return (
    <Sheet
      open={open}
      title={rule ? t("routingSheet.editTitle") : t("routingSheet.newTitle")}
      onClose={onClose}
      headRight={
        <Btn variant="filled" sm icon="check" onClick={save} disabled={locked || !hasCondition}>
          {t("routingSheet.save")}
        </Btn>
      }
    >
      {conflict && (
        <div className="hint warn" style={{ marginBottom: 10 }}>
          {t("routingSheet.conflictTitle")} {t("routingSheet.conflictBody")}
          {(conflict.onReload || conflict.onOverwrite) && (
            <div style={{ display: "flex", gap: 8, marginTop: 8 }}>
              {conflict.onReload && (
                <Btn variant="tonal" sm disabled={locked} onClick={conflict.onReload}>
                  {t("routingSheet.conflictReload")}
                </Btn>
              )}
              {conflict.onOverwrite && (
                <Btn variant="outline" sm disabled={locked} onClick={conflict.onOverwrite}>
                  {t("routingSheet.conflictOverwrite")}
                </Btn>
              )}
            </div>
          )}
        </div>
      )}
      {!hasCondition && (
        <div className="hint" style={{ marginBottom: 10 }}>
          {t("routingSheet.needCondition")}
        </div>
      )}
      <Field
        label={t("routingSheet.name")}
        readOnly={locked}
        value={draft.remarks}
        onChange={(value) => setDraft((current) => ({ ...current, remarks: value }))}
        mono={false}
      />
      <div className="field-label">{t("routingSheet.outbound")}</div>
      <Segmented
        ariaLabel={t("routingSheet.outbound")}
        disabled={locked}
        value={outboundKind}
        onChange={(kind) => {
          // The segment stays where it was until a profile/group is picked.
          if (kind === "profile") {
            setPicking(true);
          } else if (kind === "proxyGroup") {
            setPickingGroup(true);
          } else {
            setDraft((current) => ({
              ...current,
              outboundTag: kind,
              target:
                kind === "direct"
                  ? { kind: "direct" }
                  : kind === "block"
                    ? { kind: "block" }
                    : { kind: "active" },
            }));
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
          {
            value: "proxyGroup",
            label: t("proxyGroups.title"),
            disabled: proxyGroups.length === 0 && outboundKind !== "proxyGroup",
          },
        ]}
      />
      {outboundKind === "profile" && (
        <div style={{ marginTop: 10 }}>
          <ProfilePickerTrigger
            value={draft.outboundTag}
            deletedLabel={t("routes.out.deleted")}
            expanded={picking}
            onClick={() => {
              if (!locked) setPicking(true);
            }}
          />
          {!labels.has(draft.outboundTag) ? (
            <div className="hint warn" style={{ marginTop: 6 }}>
              {t("routingSheet.outboundDeletedHint")}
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
      {outboundKind === "proxyGroup" && (
        <div style={{ marginTop: 10 }}>
          <button
            type="button"
            className="select-trigger"
            aria-haspopup="dialog"
            aria-expanded={pickingGroup}
            disabled={locked}
            onClick={() => setPickingGroup(true)}
          >
            <span className="select-value picker-trigger-value">
              <span
                className="picker-trigger-name"
                dir="auto"
                style={!targetGroup ? { color: "var(--warn)" } : undefined}
              >
                {targetGroup?.name ?? t("routes.out.proxyGroupDeleted")}
              </span>
              {targetGroup && (
                <span className="picker-trigger-detail">
                  {targetGroup.engine} ·{" "}
                  {t(
                    targetGroup.mode === "manual"
                      ? "proxyGroups.mode.manual"
                      : "proxyGroups.mode.auto",
                  )}
                </span>
              )}
            </span>
            <Icon name="expand_more" className="select-arrow" />
          </button>
          {!targetGroup ? (
            <div className="hint warn" style={{ marginTop: 6 }}>
              {t("routingSheet.outboundGroupDeletedHint")}
            </div>
          ) : groupEngineMismatch ? (
            <div className="hint warn" style={{ marginTop: 6 }}>
              {t("proxyGroups.picker.engineMismatch")}
            </div>
          ) : null}
        </div>
      )}
      <div style={{ height: 12 }} />
      <RowToggle
        icon="toggle_on"
        title={t("routingSheet.enabled")}
        on={draft.enabled}
        onChange={(value) => {
          if (!locked) setDraft((current) => ({ ...current, enabled: value }));
        }}
      />
      <div style={{ height: 12 }} />
      <Field
        area
        readOnly={locked}
        label={t("routingSheet.domains")}
        value={draft.domainText}
        onChange={(value) => setDraft((current) => ({ ...current, domainText: value }))}
        placeholder={t("routingSheet.domainsPh")}
        hint={t("routingSheet.listHint")}
      />
      <Field
        area
        readOnly={locked}
        label={t("routingSheet.ips")}
        value={draft.ipText}
        onChange={(value) => setDraft((current) => ({ ...current, ipText: value }))}
        placeholder={t("routingSheet.ipsPh")}
        hint={t("routingSheet.listHint")}
      />
      <Field
        label={t("routingSheet.port")}
        readOnly={locked}
        value={draft.port}
        onChange={(value) => setDraft((current) => ({ ...current, port: value }))}
        placeholder={t("routingSheet.portPh")}
        mono={false}
      />
      <div className="field-label">{t("routingSheet.network")}</div>
      <Segmented
        ariaLabel={t("routingSheet.network")}
        disabled={locked}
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
        readOnly={locked}
        label={t("routingSheet.protocols")}
        value={draft.protocolText}
        onChange={(value) => setDraft((current) => ({ ...current, protocolText: value }))}
        placeholder={t("routingSheet.protocolsPh")}
        hint={t("routingSheet.protocolsHint")}
      />
      <Field
        area
        readOnly={locked}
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
          readOnly={locked}
          label={t("routingSheet.packages")}
          value={draft.packageText}
          onChange={(value) => setDraft((current) => ({ ...current, packageText: value }))}
          placeholder={t("routingSheet.packagesPh")}
          hint={t("routingSheet.packagesHint")}
        />
      )}
      <Field
        area
        readOnly={locked}
        label={t("routingSheet.sourceIps")}
        value={draft.sourceIpText}
        onChange={(value) => setDraft((current) => ({ ...current, sourceIpText: value }))}
        placeholder={t("routingSheet.sourceIpsPh")}
        hint={t("routingSheet.sourceIpsHint")}
      />
      {picking && (
        <ProfilePickerSheet
          value={draft.outboundTag}
          onPick={(id) =>
            setDraft((current) => ({
              ...current,
              outboundTag: id,
              target: { kind: "profile", id },
            }))
          }
          onClose={() => setPicking(false)}
        />
      )}
      {pickingGroup && (
        <TargetPickerSheet
          title={t("proxyGroups.title")}
          value={draft.target.kind === "proxyGroup" ? draft.target : { kind: "active" }}
          includeBuiltins={false}
          includeProfiles={false}
          onPick={(target) => {
            if (target.kind === "proxyGroup") setDraft((current) => ({ ...current, target }));
          }}
          onClose={() => setPickingGroup(false)}
        />
      )}
      {rule && (
        <div style={{ marginTop: 16 }}>
          <Btn
            variant="error"
            icon="delete"
            disabled={locked}
            onClick={async () => {
              const ok = await confirm({
                title: t("confirm.ruleDelete.title"),
                body: rule.remarks || undefined,
                confirmLabel: t("routingSheet.delete"),
              });
              if (!ok) return;
              onDelete(rule.id);
            }}
          >
            {t("routingSheet.delete")}
          </Btn>
        </div>
      )}
    </Sheet>
  );
}
