// ============================================================
// features/profiles/ProxyGroupActionsSheet.tsx
// Side actions sheet for a proxy group, opened by the row's
// more_vert button. Mirror of ProfileActionsSheet.
// ============================================================

import { Sheet, SheetAction } from "../../components";
import type { ProxyGroup } from "../../generated/bindings";
import { useT } from "../../i18n";

export function ProxyGroupActionsSheet({
  group,
  onClose,
  onActivate,
  onMembers,
  onEdit,
  onClone,
  onDelete,
}: {
  group: ProxyGroup | null;
  onClose: () => void;
  onActivate: (group: ProxyGroup) => void;
  onMembers: (group: ProxyGroup) => void;
  onEdit?: (group: ProxyGroup) => void;
  onClone?: (group: ProxyGroup) => void;
  onDelete?: (group: ProxyGroup) => void;
}) {
  const t = useT();
  const isSubOrigin = group?.origin.kind === "subscription";

  return (
    <Sheet open={!!group} title={group?.name} onClose={onClose}>
      {group && (
        <div style={{ display: "flex", flexDirection: "column" }}>
          <SheetAction
            icon="check_circle"
            label={t("proxyGroups.sheet.activate")}
            onClick={() => onActivate(group)}
          />
          <SheetAction
            icon="tune"
            label={t("proxyGroups.sheet.members")}
            onClick={() => onMembers(group)}
          />
          {/* A subscription-owned group is read-only: no structural edit, no delete. */}
          {!isSubOrigin && onEdit && (
            <SheetAction
              icon="edit"
              label={t("proxyGroups.sheet.edit")}
              onClick={() => onEdit(group)}
            />
          )}
          {onClone && (
            <SheetAction
              icon="content_copy"
              label={
                isSubOrigin ? t("proxyGroups.sheet.cloneToEdit") : t("proxyGroups.sheet.clone")
              }
              onClick={() => onClone(group)}
            />
          )}
          {!isSubOrigin && onDelete && (
            <>
              <div className="divider" />
              <SheetAction
                icon="delete"
                label={t("proxyGroups.sheet.delete")}
                danger
                onClick={() => onDelete(group)}
              />
            </>
          )}
        </div>
      )}
    </Sheet>
  );
}
