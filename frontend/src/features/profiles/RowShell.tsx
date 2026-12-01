import type { CSSProperties, ReactNode } from "react";
import { Card, Icon } from "../../components";

/** The trailing Edit + more_vert column shared by profile and proxy-group rows. */
export function RowTrailingActions({
  onEdit,
  onMore,
  editTitle,
  moreTitle,
}: {
  /** Omitted for a read-only row, which then has no Edit button. */
  onEdit?: () => void;
  onMore: () => void;
  editTitle: string;
  moreTitle: string;
}) {
  return (
    <div
      style={{
        display: "flex",
        flexDirection: "column",
        borderLeft: "1px solid oklch(1 0 0 / 0.05)",
      }}
    >
      {onEdit && (
        <button
          type="button"
          className="icon-btn sm"
          style={{ borderRadius: 0, flex: 1, width: 44 }}
          onClick={onEdit}
          title={editTitle}
        >
          <Icon name="edit" style={{ fontSize: 19 }} />
        </button>
      )}
      <button
        type="button"
        className="icon-btn sm"
        style={{
          borderRadius: 0,
          flex: 1,
          width: 44,
          borderTop: onEdit ? "1px solid oklch(1 0 0 / 0.05)" : undefined,
        }}
        onClick={(e) => {
          e.stopPropagation();
          onMore();
        }}
        title={moreTitle}
      >
        <Icon name="more_vert" style={{ fontSize: 19 }} />
      </button>
    </div>
  );
}

export function ProfileRowShell({
  active,
  selected = false,
  leading,
  trailing,
  endSlot,
  onClick,
  bodyPadding,
  children,
}: {
  active: boolean;
  selected?: boolean;
  leading?: ReactNode;
  trailing?: ReactNode;
  endSlot?: ReactNode;
  onClick?: () => void;
  bodyPadding?: CSSProperties["padding"];
  children: ReactNode;
}) {
  return (
    <Card
      className="flat"
      style={{
        padding: 0,
        overflow: "hidden",
        display: "flex",
        alignItems: "stretch",
        border: "1px solid oklch(1 0 0 / 0.04)",
        background: active
          ? "var(--primary-container)"
          : selected
            ? "var(--sc)"
            : "var(--sc-lowest)",
        transition: "background 0.2s",
      }}
    >
      {leading}
      <button
        type="button"
        className="btn-reset"
        onClick={onClick}
        style={{
          display: "flex",
          alignItems: "center",
          flex: 1,
          gap: 12,
          minWidth: 0,
          padding: bodyPadding ?? "12px 14px",
          textAlign: "left",
        }}
      >
        <div
          style={{
            width: 4,
            alignSelf: "stretch",
            borderRadius: 3,
            background: active ? "var(--primary)" : "transparent",
            flex: "0 0 auto",
          }}
        />
        <div style={{ flex: 1, minWidth: 0 }}>{children}</div>
        {endSlot}
      </button>
      {trailing}
    </Card>
  );
}
