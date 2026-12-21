// ============================================================
// ProxyGroupMemberRow.tsx
// One proxy-group member as the UI renders it everywhere: the profile it
// resolves to (or the identity snapshot while unavailable), the desired /
// verified-effective markers, core-reported health, and — in the editor —
// the draft selection radio; in the detail view — the live switch button.
// ============================================================

import { lazy, Suspense, useId, useState } from "react";
import { BesideSheet, Btn, EmojiLead, Icon, IconBtn, Ping } from "../../components";
import type { ProxyGroupRuntimeStatus, TestKind } from "../../generated/bindings";
import { useT } from "../../i18n";
import type { ProxyGroupMember } from "../../lib/bridge";
import { useAppStore } from "../../store/useAppStore";
import { useProfileLabels } from "../profiles/labels";
import { ProfileTestMetrics } from "../profiles/TestMetrics";
import { memberUnavailableReason, runtimeMismatch } from "./labels";

const TestLogSheet = lazy(() =>
  import("../profiles/TestLogSheet").then((module) => ({ default: module.TestLogSheet })),
);

export function ProxyGroupMemberRow({
  member,
  runtime,
  draftSelected,
  onSelectDraft,
  radioName,
  onSwitch,
  onRemove,
  onMoveUp,
  onMoveDown,
  switching = false,
  excludedReason,
}: {
  member: ProxyGroupMember;
  runtime?: ProxyGroupRuntimeStatus;
  /** Editor: this member is the draft's Manual selection. */
  draftSelected?: boolean;
  onSelectDraft?: () => void;
  /** Editor: shared name for the native radio group (one per sheet). */
  radioName?: string;
  /** Detail view: switch the running group to this member live. */
  onSwitch?: () => void;
  /** Editor (explicit lists): drop the member from the draft. */
  onRemove?: () => void;
  onMoveUp?: () => void;
  onMoveDown?: () => void;
  switching?: boolean;
  excludedReason?: string;
}) {
  const t = useT();
  const fallbackRadioName = useId();
  const labels = useProfileLabels();
  const profileId = member.profileId;
  const profileLabel = profileId ? labels.get(profileId) : undefined;
  const [log, setLog] = useState<{ id: string; kind: TestKind } | null>(null);
  const logProfile = useAppStore((s) =>
    log && log.id === profileId ? s.profiles.find((p) => p.meta.id === log.id) : undefined,
  );
  const unavailable = memberUnavailableReason(member);
  const health = runtime?.members?.find((m) => m.memberKey === member.key);
  const isEffective = runtime?.mode === "manual" && runtime.effectiveMemberKey === member.key;
  const isDesired = runtime?.mode === "manual" && runtime.desiredMemberKey === member.key;
  const mismatch = runtime ? runtimeMismatch(runtime) : false;

  const title = profileLabel?.name ?? member.identity.remarks ?? t("profiles.label.deleted");
  const endpoint = [
    member.identity.protocol,
    member.identity.address
      ? member.identity.port != null
        ? `${member.identity.address}:${member.identity.port}`
        : member.identity.address
      : null,
  ]
    .filter(Boolean)
    .join(" · ");

  const marker = (
    <>
      {isDesired && (
        <span className="member-marker desired">{t("proxyGroups.member.desired")}</span>
      )}
      {isEffective && (
        <span className="member-marker effective">{t("proxyGroups.member.effective")}</span>
      )}
      {unavailable === "withdrawn" && (
        <span className="member-marker withdrawn">{t("proxyGroups.member.withdrawn")}</span>
      )}
      {unavailable === "unavailable" && (
        <span className="member-marker unavailable">{t("proxyGroups.member.unavailable")}</span>
      )}
    </>
  );

  return (
    <div className="list-row" style={{ cursor: "default" }}>
      {onSelectDraft ? (
        <input
          type="radio"
          name={radioName ?? fallbackRadioName}
          checked={!!draftSelected}
          onChange={onSelectDraft}
          aria-label={t("proxyGroups.member.select", { name: title })}
          className="member-radio-input"
        />
      ) : (
        <div className="lr-icon">
          <Icon name={unavailable ? "error" : "dns"} />
        </div>
      )}
      <div className="lr-main">
        <div className="lr-title" dir="auto">
          <EmojiLead text={title} />
          {marker}
        </div>
        <div className="lr-sub">
          {endpoint}
          {health && health.alive === true && health.delayMs != null && (
            <>
              {" · "}
              <Ping value={health.delayMs} />
            </>
          )}
          {health?.stale === true && <> · {t("proxyGroups.member.stale")}</>}
        </div>
        {health && health.alive === false && (
          <div className="lr-sub" style={{ color: "var(--error)" }}>
            {health.lastError ?? t("proxyGroups.member.dead")}
          </div>
        )}
        {/* The last diagnostic of the member's profile, kept apart from the
            core's runtime health above: a stopped group still has results. */}
        {member.profileId && (
          <ProfileTestMetrics
            profileId={member.profileId}
            hideWhenEmpty
            label={t("proxyGroups.member.testResult")}
            align="start"
            layout="inline"
            className="lr-sub"
            onShowTestLog={
              profileId && profileLabel ? (kind) => setLog({ id: profileId, kind }) : undefined
            }
          />
        )}
        {log && logProfile && (
          <BesideSheet>
            <Suspense fallback={null}>
              <TestLogSheet
                profile={logProfile}
                kind={log.kind}
                showRerun={false}
                onClose={() => setLog(null)}
              />
            </Suspense>
          </BesideSheet>
        )}
        {excludedReason && (
          <div className="lr-sub" style={{ color: "var(--warn)" }}>
            <EmojiLead text={excludedReason} />
          </div>
        )}
        {mismatch && isDesired && runtime?.error && (
          <div className="lr-sub" style={{ color: "var(--error)" }}>
            {t("proxyGroups.member.switchFailed", { error: runtime.error })}
          </div>
        )}
      </div>
      {onMoveUp && (
        <IconBtn
          name="arrow_upward"
          sm
          title={t("proxyGroups.member.moveUp")}
          aria-label={t("proxyGroups.member.moveUp")}
          onClick={onMoveUp}
        />
      )}
      {onMoveDown && (
        <IconBtn
          name="arrow_downward"
          sm
          title={t("proxyGroups.member.moveDown")}
          aria-label={t("proxyGroups.member.moveDown")}
          onClick={onMoveDown}
        />
      )}
      {onRemove && (
        <IconBtn
          name="delete"
          sm
          title={t("proxyGroups.member.remove")}
          aria-label={t("proxyGroups.member.remove")}
          onClick={onRemove}
        />
      )}
      {/* The effective member stays switchable while the desire differs (or a
          failed switch is outstanding) so it can be restored; it is inert
          only once desire and effective already agree. */}
      {onSwitch && (
        <Btn
          variant="tonal"
          sm
          icon="swap_horiz"
          disabled={
            switching ||
            unavailable != null ||
            (isEffective && runtime?.desiredMemberKey === member.key && !runtime?.error)
          }
          onClick={onSwitch}
          aria-label={t("proxyGroups.member.switchTo", { name: title })}
        >
          {t("proxyGroups.member.switch")}
        </Btn>
      )}
    </div>
  );
}
