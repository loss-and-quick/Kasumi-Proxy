import { Btn, Dialog } from "../../components";
import type { Profile } from "../../generated/bindings";
import { useFormatters, useT } from "../../i18n";
import { findProfileProxyGroups } from "../../lib/proxy-groups";
import { useAppStore } from "../../store/useAppStore";

export function DeleteProfileDialog({
  profile,
  onClose,
  onConfirm,
}: {
  profile: Profile | null;
  onClose: () => void;
  onConfirm: (profile: Profile) => void;
}) {
  const t = useT();
  const { formatList } = useFormatters();
  const proxyGroups = useAppStore((s) => s.proxyGroups);

  const memberOfGroups = profile ? findProfileProxyGroups(profile.meta.id, proxyGroups) : [];

  return (
    <Dialog
      open={!!profile}
      icon="delete"
      iconColor={{ bg: "var(--error-container)", fg: "oklch(0.92 0.04 25)" }}
      title={t("profiles.confirmDel.title")}
      onClose={onClose}
      actions={
        <>
          <Btn variant="text" onClick={onClose}>
            {t("profiles.confirmDel.cancel")}
          </Btn>
          <Btn variant="error" onClick={() => profile && onConfirm(profile)}>
            {t("profiles.confirmDel.delete")}
          </Btn>
        </>
      }
    >
      <b style={{ color: "var(--on-surface)" }}>{profile?.meta.remarks}</b>{" "}
      {t("profiles.confirmDel.body")}
      {memberOfGroups.length > 0 && (
        <div style={{ marginTop: 8, fontSize: 13, color: "var(--warn)" }}>
          {t("profiles.delete.groupMemberWarning", {
            groups: formatList(memberOfGroups.map((g) => g.name)),
          })}
        </div>
      )}
    </Dialog>
  );
}
