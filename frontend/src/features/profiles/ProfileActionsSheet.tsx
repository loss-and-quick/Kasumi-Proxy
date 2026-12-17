import { ActionsSheet, type SheetActionItem } from "../../components";
import type { Profile, TestKind } from "../../generated/bindings";
import { useT } from "../../i18n";

export function ProfileActionsSheet({
  profile,
  onClose,
  onUse,
  onEdit,
  onClone,
  onShare,
  onShowQr,
  onTest,
  onDelete,
  pinging,
  speedTesting,
}: {
  profile: Profile | null;
  onClose: () => void;
  onUse: (profile: Profile) => void;
  onEdit: (profile: Profile) => void;
  onClone: (profile: Profile) => void;
  onShare: (profile: Profile) => void;
  onShowQr: (profile: Profile) => void;
  onTest: (profile: Profile, kind: TestKind) => void;
  onDelete: (profile: Profile) => void;
  pinging: boolean;
  speedTesting: boolean;
}) {
  const t = useT();
  // Any test in progress contends for a core / the exec channel, so block every
  // test action while one runs — not just the matching category.
  const busy = pinging || speedTesting;

  const items: SheetActionItem[] = profile
    ? [
        {
          key: "use",
          icon: "check_circle",
          label: t("profiles.sheet.useProfile"),
          onClick: () => onUse(profile),
        },
        {
          key: "edit",
          icon: "edit",
          label: t("profiles.sheet.edit"),
          onClick: () => onEdit(profile),
        },
        {
          key: "clone",
          icon: "content_copy",
          label: t("profiles.sheet.clone"),
          onClick: () => onClone(profile),
        },
        {
          key: "share",
          icon: "ios_share",
          label: t("profiles.sheet.share"),
          onClick: () => onShare(profile),
        },
        {
          key: "qr",
          icon: "qr_code_2",
          label: t("profiles.sheet.qr"),
          onClick: () => onShowQr(profile),
        },
        {
          key: "tcpPing",
          icon: "lan",
          label: t("profiles.sheet.latency"),
          onClick: () => onTest(profile, "tcpPing"),
          disabled: busy,
        },
        {
          key: "realPing",
          icon: "travel_explore",
          label: t("profiles.sheet.realLatency"),
          onClick: () => onTest(profile, "realPing"),
          disabled: busy,
        },
        {
          key: "speed",
          icon: "speed",
          label: t("profiles.sheet.speedtest"),
          onClick: () => onTest(profile, "speed"),
          disabled: busy,
        },
        {
          key: "delete",
          icon: "delete",
          label: t("profiles.sheet.delete"),
          danger: true,
          dividerBefore: true,
          onClick: () => onDelete(profile),
        },
      ]
    : [];

  return (
    <ActionsSheet open={!!profile} title={profile?.meta.remarks} onClose={onClose} items={items} />
  );
}
