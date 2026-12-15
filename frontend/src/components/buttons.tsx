import type { CSSProperties, ReactNode } from "react";
import { Icon } from "./icons";

type Variant = "filled" | "tonal" | "outline" | "text" | "error";

export const Btn = ({
  variant = "filled",
  icon,
  children,
  onClick,
  className = "",
  sm,
  block,
  disabled,
  style,
  "aria-label": ariaLabel,
}: {
  variant?: Variant;
  icon?: string;
  children?: ReactNode;
  onClick?: () => void;
  className?: string;
  sm?: boolean;
  block?: boolean;
  disabled?: boolean;
  style?: CSSProperties;
  "aria-label"?: string;
}) => (
  <button
    type="button"
    className={`btn btn-${variant} ${sm ? "btn-sm " : ""}${block ? "btn-block " : ""}${className}`}
    onClick={onClick}
    disabled={disabled}
    aria-label={ariaLabel}
    style={style}
  >
    {icon && <Icon name={icon} />}
    {children}
  </button>
);

export const Chip = ({
  active,
  icon,
  children,
  onClick,
  ariaPressed,
  disabled,
}: {
  active?: boolean;
  icon?: string;
  children: ReactNode;
  onClick?: () => void;
  /** Rendered as aria-pressed when set (toggle-style chips only). */
  ariaPressed?: boolean;
  disabled?: boolean;
}) => (
  <button
    type="button"
    className={`chip${active ? " active" : ""}`}
    onClick={onClick}
    aria-pressed={ariaPressed}
    disabled={disabled}
  >
    {icon && <Icon name={icon} />}
    {children}
  </button>
);
