import { Fragment, type ReactNode } from "react";
import { SheetAction } from "./layout";
import { Sheet } from "./overlays";

/** One action in an {@link ActionsSheet}. */
export interface SheetActionItem {
  key: string;
  icon: string;
  label: string;
  sub?: string;
  onClick?: () => void;
  disabled?: boolean;
  danger?: boolean;
  /** Draw a divider above this item instead of between every pair. */
  dividerBefore?: boolean;
}

/**
 * The shared action list of a row's overflow sheet: profiles and proxy groups
 * present their applicable actions in the same sheet, order and styling.
 */
export function ActionsSheet({
  open,
  title,
  onClose,
  items,
  notice,
}: {
  open: boolean;
  title?: string;
  onClose: () => void;
  items: SheetActionItem[];
  /** A line above the actions explaining why some of them are disabled. */
  notice?: ReactNode;
}) {
  return (
    <Sheet open={open} title={title} onClose={onClose}>
      {notice && (
        <div className="hint warn" style={{ marginBottom: 8 }}>
          {notice}
        </div>
      )}
      <div style={{ display: "flex", flexDirection: "column" }}>
        {items.map((item) => (
          <Fragment key={item.key}>
            {item.dividerBefore && <div className="divider" />}
            <SheetAction
              icon={item.icon}
              label={item.label}
              sub={item.sub}
              onClick={item.onClick}
              disabled={item.disabled}
              danger={item.danger}
            />
          </Fragment>
        ))}
      </div>
    </Sheet>
  );
}
