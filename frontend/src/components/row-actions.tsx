import { Icon } from "./icons";

/**
 * The stacked edit / overflow affordance every list row carries: a vertical
 * column of two icon buttons separated from the row's content by its own
 * border, so a proxy-group row offers exactly what a profile row offers.
 */
export function RowActions({
  onEdit,
  onMore,
  editLabel,
  moreLabel,
  disabled,
}: {
  onEdit: () => void;
  onMore: () => void;
  editLabel: string;
  moreLabel: string;
  disabled?: boolean;
}) {
  return (
    <div
      style={{
        display: "flex",
        flexDirection: "column",
        alignSelf: "stretch",
        borderLeft: "1px solid oklch(1 0 0 / 0.05)",
      }}
    >
      <button
        type="button"
        className="icon-btn sm"
        style={{ borderRadius: 0, flex: 1, width: 44 }}
        onClick={onEdit}
        title={editLabel}
        aria-label={editLabel}
        disabled={disabled}
      >
        <Icon name="edit" style={{ fontSize: 19 }} />
      </button>
      <button
        type="button"
        className="icon-btn sm"
        style={{
          borderRadius: 0,
          flex: 1,
          width: 44,
          borderTop: "1px solid oklch(1 0 0 / 0.05)",
        }}
        onClick={onMore}
        title={moreLabel}
        aria-label={moreLabel}
        disabled={disabled}
      >
        <Icon name="more_vert" style={{ fontSize: 19 }} />
      </button>
    </div>
  );
}
