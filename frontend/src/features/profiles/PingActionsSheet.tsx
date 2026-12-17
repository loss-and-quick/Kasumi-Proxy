import { ActionsSheet, type SheetActionItem } from "../../components";
import type { TestKind } from "../../generated/bindings";
import { useT } from "../../i18n";
import { pingNotice } from "../proxy-groups/ping";

export function PingActionsSheet({
  open,
  title,
  onClose,
  onTestAll,
  onDeleteUnreachable,
  onSelectBest,
  blockedReason,
  notice,
  pinging,
  speedTesting,
}: {
  open: boolean;
  /** Defaults to the profile section's title. */
  title?: string;
  onClose: () => void;
  onTestAll: (kind: TestKind) => void;
  /** Ordinary profile groups only: the cleanup actions act on a group's
   *  profiles, which proxy groups have no equivalent of. */
  onDeleteUnreachable?: () => void;
  onSelectBest?: () => void;
  /** Why every test action is currently unavailable (a stale resolution, no
   *  targets): shown in the sheet instead of silently doing nothing. */
  blockedReason?: string;
  /** A visible but non-blocking message (a failed request the user may retry). */
  notice?: string;
  pinging: boolean;
  speedTesting: boolean;
}) {
  const t = useT();
  // Any test in progress spins up a core and contends for the exec channel, so
  // block every test action while one runs — not just the matching category.
  const busy = pinging || speedTesting;
  const testDisabled = busy || blockedReason != null;

  const items: SheetActionItem[] = [
    {
      key: "tcpPing",
      icon: "lan",
      label: t("profiles.pingSheet.tcping"),
      sub: t("profiles.pingSheet.tcpingSub"),
      onClick: () => onTestAll("tcpPing"),
      disabled: testDisabled,
    },
    {
      key: "realPing",
      icon: "travel_explore",
      label: t("profiles.pingSheet.realping"),
      sub: t("profiles.pingSheet.realpingSub"),
      onClick: () => onTestAll("realPing"),
      disabled: testDisabled,
    },
    {
      key: "speed",
      icon: "speed",
      label: t("profiles.pingSheet.speedtest"),
      sub: t("profiles.pingSheet.speedtestSub"),
      onClick: () => onTestAll("speed"),
      disabled: testDisabled,
    },
  ];
  if (onDeleteUnreachable) {
    items.push({
      key: "deleteUnreachable",
      icon: "wifi_off",
      label: t("profiles.pingSheet.deleteUnreachable"),
      sub: t("profiles.pingSheet.deleteUnreachableSub"),
      dividerBefore: true,
      onClick: onDeleteUnreachable,
    });
  }
  if (onSelectBest) {
    items.push({
      key: "selectBest",
      icon: "stars",
      label: t("profiles.pingSheet.selectBest"),
      sub: t("profiles.pingSheet.selectBestSub"),
      onClick: onSelectBest,
    });
  }

  return (
    <ActionsSheet
      open={open}
      title={title ?? t("profiles.pingSheet.title")}
      onClose={onClose}
      items={items}
      notice={pingNotice({ blockedReason, notice })}
    />
  );
}
