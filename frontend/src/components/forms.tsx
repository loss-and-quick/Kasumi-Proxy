import {
  type CSSProperties,
  createContext,
  type KeyboardEvent,
  useCallback,
  useContext,
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type WheelEvent,
} from "react";
import { createPortal } from "react-dom";
import type { FetchMode } from "../generated/bindings";
import { useT } from "../i18n";
import { fuzzyScore, NO_MATCH } from "../lib/fuzzy";
import { Btn } from "./buttons";
import { Icon } from "./icons";
import { Dialog } from "./overlays";

/**
 * Number inputs mutate their value on wheel scroll while focused, even once the
 * cursor has left them; blur on wheel so the event falls through to page scroll.
 * Shared so every numeric `<input>` (Field and one-off inline ones) behaves alike.
 */
export const blurOnWheel = (e: WheelEvent<HTMLInputElement>) => e.currentTarget.blur();

type Opt<T extends string> = T | { value: T; label: string };
/** A group renders a non-selectable header above its options (replaces <optgroup>). */
type OptGroup<T extends string> = { group: string; options: Opt<T>[] };
type SelectItem<T extends string> = Opt<T> | OptGroup<T>;

/** The id of the text a row shows next to its control, so a bare switch inside
 *  a settings row is announced by that text instead of as "switch". */
export const ControlLabelContext = createContext<string | undefined>(undefined);

export const Switch = ({
  on,
  onChange,
  label,
  disabled,
}: {
  on: boolean;
  disabled?: boolean;
  onChange: (v: boolean) => void;
  /** Spoken name, when no surrounding row labels it. */
  label?: string;
}) => {
  const labelledBy = useContext(ControlLabelContext);
  return (
    <button
      type="button"
      className={`switch${on ? " on" : ""}`}
      disabled={disabled}
      onClick={() => onChange(!on)}
      role="switch"
      aria-checked={on}
      aria-label={label}
      aria-labelledby={label ? undefined : labelledBy}
    />
  );
};

export function Segmented<T extends string>({
  options,
  value,
  onChange,
  size,
  disabled,
  label,
  hint,
  ariaLabel,
}: {
  options: (Opt<T> | { value: T; label: string; disabled?: boolean })[];
  value: T;
  onChange: (v: T) => void;
  /** "sm" is the compact variant for a control sitting on the right of a row. */
  size?: "sm";
  disabled?: boolean;
  /** Field label above the control; also names the group for screen readers. */
  label?: string;
  hint?: string;
  ariaLabel?: string;
}) {
  const t = useT();
  const group = (
    <fieldset className={`segmented${size ? ` ${size}` : ""}`} aria-label={ariaLabel ?? label}>
      {options.map((o) => {
        const val = typeof o === "string" ? o : o.value;
        const raw = typeof o === "string" ? (o === "" ? t("common.none") : o) : o.label;
        // Non-breaking hyphens keep "sing-box" / "xtls-rprx-vision" whole when a label wraps.
        const lab = raw.replace(/-/g, "\u2011");
        const off = disabled || (typeof o === "object" && "disabled" in o && o.disabled);
        return (
          <button
            type="button"
            key={val}
            aria-pressed={value === val}
            className={value === val ? "active" : ""}
            disabled={off}
            onClick={() => value !== val && onChange(val)}
          >
            {lab}
          </button>
        );
      })}
    </fieldset>
  );
  if (!label && !hint) return group;
  return (
    <div className="field">
      {label && <div className="field-label">{label}</div>}
      {group}
      {hint && (
        <div className="hint" style={{ marginTop: 6 }}>
          {hint}
        </div>
      )}
    </div>
  );
}

export function Field({
  label,
  value,
  onChange,
  placeholder,
  type = "text",
  mono = true,
  hint,
  error,
  area,
  min,
  commitOnBlur,
  readOnly,
  onFocus,
  onBlur,
  onKeyDown,
}: {
  label?: string;
  value: string | number;
  onChange: (v: string) => void;
  placeholder?: string;
  type?: string;
  mono?: boolean;
  hint?: string;
  error?: string;
  area?: boolean;
  min?: number;
  /** Edit a local copy and hand it over when the field loses focus (or on
   *  Enter, for one line) instead of on every keystroke. For values that are
   *  written to the backend: typing stays smooth, the cursor stays put, and a
   *  number field can be cleared while retyping without saving 0. */
  commitOnBlur?: boolean;
  readOnly?: boolean;
  onFocus?: () => void;
  onBlur?: () => void;
  onKeyDown?: (event: KeyboardEvent<HTMLInputElement>) => void;
}) {
  const [draft, setDraft] = useState<string | null>(null);
  const id = useId();
  const shown = commitOnBlur && draft !== null ? draft : value;
  const edit = (v: string) => (commitOnBlur ? setDraft(v) : onChange(v));
  const commit = () => {
    if (draft === null) return;
    setDraft(null);
    // An emptied number field means "not done typing": keep the saved value.
    if (type === "number" && draft.trim() === "") return;
    if (draft !== String(value)) onChange(draft);
  };
  const handleBlur = () => {
    if (commitOnBlur) commit();
    onBlur?.();
  };
  return (
    <div className="field">
      {label && (
        <label className="field-label" htmlFor={id}>
          {label}
        </label>
      )}
      {area ? (
        <textarea
          id={id}
          className="input"
          style={mono ? undefined : { fontFamily: "var(--font-ui)" }}
          value={shown}
          readOnly={readOnly}
          placeholder={placeholder}
          onChange={(e) => edit(e.target.value)}
          onFocus={onFocus}
          onBlur={handleBlur}
        />
      ) : (
        <input
          id={id}
          className="input"
          style={{
            ...(mono && type !== "number" ? null : { fontFamily: "var(--font-ui)" }),
            ...(error ? { borderBottomColor: "var(--error)" } : null),
          }}
          type={type}
          min={min}
          value={shown}
          readOnly={readOnly}
          placeholder={placeholder}
          onChange={(e) => edit(e.target.value)}
          onFocus={onFocus}
          onBlur={handleBlur}
          onKeyDown={
            commitOnBlur
              ? (e) => {
                  if (e.key === "Enter") e.currentTarget.blur();
                }
              : onKeyDown
          }
          onWheel={type === "number" ? blurOnWheel : undefined}
        />
      )}
      {error ? (
        <div className="hint error" style={{ marginTop: 5 }}>
          {error}
        </div>
      ) : hint ? (
        <div className="hint" style={{ marginTop: 5 }}>
          {hint}
        </div>
      ) : null}
    </div>
  );
}

/** A bare number box that commits on blur or Enter, like `Field`'s
 *  `commitOnBlur`: clearing it to retype doesn't save 0, and nothing is written
 *  until the number is finished. */
export function NumberInput({
  value,
  onCommit,
  className = "input compact",
  ariaLabel,
  style,
}: {
  value: number | null | undefined;
  onCommit: (n: number) => void;
  className?: string;
  ariaLabel?: string;
  style?: CSSProperties;
}) {
  const [draft, setDraft] = useState<string | null>(null);
  const commit = () => {
    if (draft === null) return;
    setDraft(null);
    const n = Number(draft);
    if (draft.trim() !== "" && Number.isFinite(n) && n !== value) onCommit(n);
  };
  return (
    <input
      className={className}
      type="number"
      inputMode="numeric"
      aria-label={ariaLabel}
      style={style}
      value={draft ?? (typeof value === "number" ? value : "")}
      onChange={(e) => setDraft(e.target.value)}
      onBlur={commit}
      onKeyDown={(e) => {
        if (e.key === "Enter") e.currentTarget.blur();
      }}
      onWheel={blurOnWheel}
    />
  );
}

const pad2 = (n: number) => String(n).padStart(2, "0");

// Clock-dial geometry (SVG viewBox is DIAL_SIZE square, centred at DIAL_C).
const DIAL_SIZE = 256;
const DIAL_C = DIAL_SIZE / 2;
const RING_OUTER = 100; // hours 0–11 and the minute ring
const RING_INNER = 62; // hours 12–23
const toRad = (deg: number) => (deg * Math.PI) / 180;
const dialPos = (deg: number, r: number) => ({
  x: DIAL_C + r * Math.sin(toRad(deg)),
  y: DIAL_C - r * Math.cos(toRad(deg)),
});

/**
 * Material-3 clock-dial used by IntervalField. Drives an hour/minute pair via
 * pointer drag on a circular face; releasing in hour mode auto-advances to
 * minutes, like the Android time picker. Hours fill two rings (0–11 outer,
 * 12–23 inner) so the whole 0–23 range — including 0 — is reachable.
 */
function ClockDial({
  mode,
  setMode,
  h,
  m,
  setH,
  setM,
}: {
  mode: "h" | "m";
  setMode: (mode: "h" | "m") => void;
  h: number;
  m: number;
  setH: (h: number) => void;
  setM: (m: number) => void;
}) {
  const t = useT();
  const svgRef = useRef<SVGSVGElement>(null);
  const dragging = useRef(false);
  // Drives the hand's CSS transition: animate the sweep on tap, but track the
  // pointer 1:1 while dragging (no lag).
  const [dragActive, setDragActive] = useState(false);
  // Auto-advance hours → minutes after a short beat so the picked hour is
  // visible before the dial flips (instant felt jarring).
  const advanceTimer = useRef<ReturnType<typeof setTimeout>>(undefined);
  useEffect(() => () => clearTimeout(advanceTimer.current), []);

  const apply = (e: React.PointerEvent) => {
    const svg = svgRef.current;
    if (!svg) return;
    const rect = svg.getBoundingClientRect();
    const dx = ((e.clientX - rect.left) / rect.width) * DIAL_SIZE - DIAL_C;
    const dy = ((e.clientY - rect.top) / rect.height) * DIAL_SIZE - DIAL_C;
    let deg = (Math.atan2(dx, -dy) * 180) / Math.PI;
    if (deg < 0) deg += 360;
    if (mode === "h") {
      const idx = Math.round(deg / 30) % 12;
      const inner = Math.hypot(dx, dy) < (RING_OUTER + RING_INNER) / 2;
      setH(inner ? idx + 12 : idx);
    } else {
      setM(Math.round(deg / 6) % 60);
    }
  };

  // Highlighted value drives the hand + selector; outer-ring hours and the 0–55
  // minute labels sit on RING_OUTER, inner-ring hours on RING_INNER. The hand
  // is drawn pointing straight up and rotated, so a CSS transition on the
  // rotation animates the sweep between values (like the Android picker).
  const selDeg = mode === "h" ? (h % 12) * 30 : m * 6;
  const selR = mode === "h" && h >= 12 ? RING_INNER : RING_OUTER;
  const onLabel = mode === "h" || m % 5 === 0;

  const labels =
    mode === "h"
      ? [
          ...Array.from({ length: 12 }, (_, i) => ({ v: i, r: RING_OUTER })),
          ...Array.from({ length: 12 }, (_, i) => ({ v: i + 12, r: RING_INNER })),
        ]
      : Array.from({ length: 12 }, (_, i) => ({ v: i * 5, r: RING_OUTER }));

  return (
    <div className="timepicker">
      <div className="timepicker-head">
        <div className="timepicker-seg">
          <button
            type="button"
            className={`timepicker-num${mode === "h" ? " active" : ""}`}
            onClick={() => {
              clearTimeout(advanceTimer.current);
              setMode("h");
            }}
          >
            {pad2(h)}
          </button>
          <span className="timepicker-unit">{t("interval.hours")}</span>
        </div>
        <span className="timepicker-colon">:</span>
        <div className="timepicker-seg">
          <button
            type="button"
            className={`timepicker-num${mode === "m" ? " active" : ""}`}
            onClick={() => {
              clearTimeout(advanceTimer.current);
              setMode("m");
            }}
          >
            {pad2(m)}
          </button>
          <span className="timepicker-unit">{t("interval.minutes")}</span>
        </div>
      </div>

      <svg
        ref={svgRef}
        className="timepicker-dial"
        viewBox={`0 0 ${DIAL_SIZE} ${DIAL_SIZE}`}
        width={DIAL_SIZE}
        height={DIAL_SIZE}
        role="presentation"
        onPointerDown={(e) => {
          svgRef.current?.setPointerCapture(e.pointerId);
          clearTimeout(advanceTimer.current);
          dragging.current = true;
          setDragActive(true);
          apply(e);
        }}
        onPointerMove={(e) => {
          if (dragging.current) apply(e);
        }}
        onPointerUp={() => {
          if (!dragging.current) return;
          dragging.current = false;
          setDragActive(false);
          if (mode === "h") advanceTimer.current = setTimeout(() => setMode("m"), 320);
        }}
      >
        <circle cx={DIAL_C} cy={DIAL_C} r={DIAL_C - 8} className="dial-face" />
        <g
          className={`dial-hand-group${dragActive ? " dragging" : ""}`}
          style={{ transform: `rotate(${selDeg}deg)` }}
        >
          <line x1={DIAL_C} y1={DIAL_C} x2={DIAL_C} y2={DIAL_C - selR} className="dial-hand" />
          <circle cx={DIAL_C} cy={DIAL_C - selR} r={20} className="dial-selector" />
          {!onLabel && <circle cx={DIAL_C} cy={DIAL_C - selR} r={2} className="dial-pivot-end" />}
        </g>
        <circle cx={DIAL_C} cy={DIAL_C} r={5} className="dial-pivot" />
        {/* key={mode} remounts the set on each hour⇄minute switch, replaying the
            fade/scale so the dial transition reads as a crossfade. */}
        <g className="dial-labels" key={mode}>
          {labels.map(({ v, r }) => {
            const idx = mode === "h" ? v % 12 : v / 5;
            const p = dialPos(idx * 30, r);
            const selected = (mode === "h" ? h : m) === v;
            return (
              <text
                key={v}
                x={p.x}
                y={p.y}
                className={`dial-label${selected ? " selected" : ""}${r === RING_INNER ? " inner" : ""}`}
              >
                {pad2(v)}
              </text>
            );
          })}
        </g>
      </svg>
    </div>
  );
}

/**
 * Interval picker for a duration stored as a minute count. Tapping the field
 * opens a Material-3 clock-dial dialog (see ClockDial). Built in-house rather
 * than reusing `<input type="time">`: that native control is a wall-clock widget
 * whose desktop (WebKitGTK) implementation could not reach a 0-hour value. Hours
 * are capped at 23 and minutes at 59 (max interval 23:59).
 */
export const IntervalField = ({
  label,
  minutes,
  onChange,
  error,
}: {
  label?: string;
  minutes: number;
  onChange: (minutes: number) => void;
  error?: string;
}) => {
  const t = useT();
  const safe = Math.max(0, Math.floor(minutes) || 0);
  const h = Math.floor(safe / 60);
  const m = safe % 60;

  const [open, setOpen] = useState(false);
  const [mode, setMode] = useState<"h" | "m">("h");
  const [draftH, setDraftH] = useState(h);
  const [draftM, setDraftM] = useState(m);

  const openPicker = () => {
    setDraftH(h);
    setDraftM(m);
    setMode("h");
    setOpen(true);
  };
  const commit = () => {
    onChange(draftH * 60 + draftM);
    setOpen(false);
  };

  return (
    <div className="field">
      {label && <div className="field-label">{label}</div>}
      <button
        type="button"
        className="input interval-trigger"
        style={error ? { borderBottomColor: "var(--error)" } : undefined}
        onClick={openPicker}
      >
        <span>{`${pad2(h)}:${pad2(m)}`}</span>
        <Icon name="schedule" />
      </button>
      {error ? (
        <div className="hint error" style={{ marginTop: 5 }}>
          {error}
        </div>
      ) : null}
      {/* Portal to <body>: the picker opens from inside a Sheet, so a centred
          dialog must escape that sheet's absolute-positioned, clipped body and
          out-stack it (sheet-over-sheet would just overlap at the bottom). */}
      {createPortal(
        <Dialog
          open={open}
          title={t("interval.pickTitle")}
          onClose={() => setOpen(false)}
          actions={
            <>
              <Btn variant="text" onClick={() => setOpen(false)}>
                {t("interval.cancel")}
              </Btn>
              <Btn variant="text" onClick={commit}>
                {t("interval.ok")}
              </Btn>
            </>
          }
        >
          <ClockDial
            mode={mode}
            setMode={setMode}
            h={draftH}
            m={draftM}
            setH={setDraftH}
            setM={setDraftM}
          />
        </Dialog>,
        document.body,
      )}
    </div>
  );
};

const normOpt = <T extends string>(o: Opt<T>, none: string): { value: T; label: string } =>
  typeof o === "string" ? { value: o, label: o === "" ? none : o } : o;

/** Menus longer than this get a filter box, so a long list never has to be scrolled through. */
const SEARCH_THRESHOLD = 8;

const isGroup = <T extends string>(o: SelectItem<T>): o is OptGroup<T> =>
  typeof o === "object" && "group" in o;

/**
 * Custom dropdown that renders an identical Material menu on every platform,
 * instead of the OS-native <select> popup. The menu lives in a portal and is
 * positioned over the trigger so it escapes scroll/overflow clipping; it flips
 * above the trigger when there is more room there.
 */
export function Select<T extends string>({
  label,
  value,
  onChange,
  options,
  disabled,
  hint,
  placeholder,
  className,
  style,
}: {
  label?: string;
  value: T;
  onChange: (v: T) => void;
  options: SelectItem<T>[];
  disabled?: boolean;
  hint?: string;
  /** Shown on the trigger when no option matches `value`. */
  placeholder?: string;
  /** Extra class / inline style for the trigger button (sizing, flex). */
  className?: string;
  style?: CSSProperties;
}) {
  const t = useT();
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  // Flatten into a render list (group headers + options) and a flat list of the
  // selectable options (for label lookup and keyboard navigation).
  const all: { value: T; label: string }[] = [];
  for (const item of options) {
    for (const inner of isGroup(item) ? item.options : [item])
      all.push(normOpt(inner, t("common.none")));
  }
  const current = all.find((o) => o.value === value);
  const searchable = all.length > SEARCH_THRESHOLD;
  const matches = (o: { value: T; label: string }) =>
    !query.trim() || fuzzyScore(`${o.label} ${o.value}`, query) > NO_MATCH;
  const rows: ({ header: string } | { value: T; label: string })[] = [];
  const selectable: { value: T; label: string }[] = [];
  for (const item of options) {
    const inner = (isGroup(item) ? item.options : [item])
      .map((o) => normOpt(o, t("common.none")))
      .filter(matches);
    if (isGroup(item) && inner.length) rows.push({ header: item.group });
    rows.push(...inner);
    selectable.push(...inner);
  }

  const [active, setActive] = useState(0);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState<{
    left: number;
    top: number;
    width: number;
    maxHeight: number;
    up: boolean;
  } | null>(null);

  const place = useCallback(() => {
    const el = triggerRef.current;
    if (!el) return;
    const r = el.getBoundingClientRect();
    const margin = 8;
    const below = window.innerHeight - r.bottom - margin;
    const above = r.top - margin;
    const up = below < 220 && above > below;
    const maxHeight = Math.max(120, Math.min(320, up ? above : below));
    setPos({ left: r.left, top: up ? r.top : r.bottom, width: r.width, maxHeight, up });
  }, []);

  useLayoutEffect(() => {
    if (open) place();
  }, [open, place]);

  // Reposition (rather than tear down) while open so the menu tracks the trigger
  // through scroll/resize; capture phase catches inner scroll containers too.
  useEffect(() => {
    if (!open) return;
    const onMove = () => place();
    window.addEventListener("scroll", onMove, true);
    window.addEventListener("resize", onMove);
    return () => {
      window.removeEventListener("scroll", onMove, true);
      window.removeEventListener("resize", onMove);
    };
  }, [open, place]);

  // Keep the active option in view as it changes.
  useEffect(() => {
    if (!open) return;
    menuRef.current
      ?.querySelector<HTMLElement>(`[data-idx="${active}"]`)
      ?.scrollIntoView({ block: "nearest" });
  }, [open, active]);

  const openMenu = () => {
    if (disabled) return;
    const idx = all.findIndex((o) => o.value === value);
    setActive(idx < 0 ? 0 : idx);
    setQuery("");
    setOpen(true);
  };

  const choose = (v: T) => {
    onChange(v);
    setOpen(false);
    triggerRef.current?.focus();
  };

  const onKey = (e: KeyboardEvent) => {
    // Typing into the filter box: let space/Home/End edit the text.
    const inSearch = e.target instanceof HTMLInputElement;
    if (inSearch && (e.key === " " || e.key === "Home" || e.key === "End")) return;
    if (!open) {
      if (e.key === "ArrowDown" || e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        openMenu();
      }
      return;
    }
    if (e.key === "Escape") {
      e.preventDefault();
      setOpen(false);
      triggerRef.current?.focus();
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      setActive((i) => Math.min(selectable.length - 1, i + 1));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setActive((i) => Math.max(0, i - 1));
    } else if (e.key === "Home") {
      e.preventDefault();
      setActive(0);
    } else if (e.key === "End") {
      e.preventDefault();
      setActive(selectable.length - 1);
    } else if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      const opt = selectable[active];
      if (opt) choose(opt.value);
    }
  };

  const trigger = (
    <button
      type="button"
      ref={triggerRef}
      className={`select-trigger${className ? ` ${className}` : ""}`}
      style={style}
      disabled={disabled}
      aria-haspopup="listbox"
      aria-expanded={open}
      onClick={() => (open ? setOpen(false) : openMenu())}
      onKeyDown={onKey}
    >
      <span className={`select-value${current ? "" : " placeholder"}`}>
        {current ? current.label : (placeholder ?? "")}
      </span>
      <Icon name="expand_more" className={`select-arrow${open ? " up" : ""}`} />
    </button>
  );

  const menu =
    open && pos
      ? createPortal(
          <>
            <button
              type="button"
              className="select-overlay"
              aria-label={t("common.close")}
              onClick={() => setOpen(false)}
            />
            <div
              ref={menuRef}
              className={`select-menu${pos.up ? " up" : ""}`}
              role="listbox"
              tabIndex={-1}
              style={{
                left: pos.left,
                width: pos.width,
                maxHeight: pos.maxHeight,
                ...(pos.up ? { bottom: window.innerHeight - pos.top } : { top: pos.top }),
              }}
              onKeyDown={onKey}
            >
              {searchable && (
                <div className="select-search">
                  <Icon name="search" />
                  <input
                    // biome-ignore lint/a11y/noAutofocus: the filter is the point of opening a long menu
                    autoFocus
                    value={query}
                    placeholder={t("common.search")}
                    aria-label={t("common.search")}
                    onChange={(e) => {
                      setQuery(e.target.value);
                      setActive(0);
                    }}
                  />
                </div>
              )}
              {searchable && selectable.length === 0 && (
                <div className="select-empty">{t("common.noMatches")}</div>
              )}
              {rows.map((row) =>
                "header" in row ? (
                  <div key={`h-${row.header}`} className="select-group">
                    {row.header}
                  </div>
                ) : (
                  <button
                    type="button"
                    key={row.value}
                    data-idx={selectable.indexOf(row)}
                    role="option"
                    aria-selected={row.value === value}
                    className={`select-option${row.value === value ? " selected" : ""}${
                      selectable.indexOf(row) === active ? " active" : ""
                    }`}
                    onClick={() => choose(row.value)}
                    onPointerEnter={() => setActive(selectable.indexOf(row))}
                  >
                    <span className="select-option-label">{row.label}</span>
                    {row.value === value ? <Icon name="check" className="select-check" /> : null}
                  </button>
                ),
              )}
            </div>
          </>,
          document.body,
        )
      : null;

  if (!label && !hint) {
    return (
      <>
        {trigger}
        {menu}
      </>
    );
  }

  return (
    <div className="field">
      {label && <div className="field-label">{label}</div>}
      {trigger}
      {hint ? (
        <div className="hint" style={{ marginTop: 5 }}>
          {hint}
        </div>
      ) : null}
      {menu}
    </div>
  );
}

/** How a download (subscription, geo file) reaches the network. One control so
 *  every place that asks it reads the same. */
export function UpdateModeControl({
  value,
  onChange,
}: {
  value: FetchMode;
  onChange: (v: FetchMode) => void;
}) {
  const t = useT();
  const full: Record<FetchMode, string> = {
    auto: t("common.mode.auto"),
    proxy: t("common.mode.proxy"),
    direct: t("common.mode.direct"),
  };
  return (
    <div className="field">
      <div className="field-label">{t("common.updateMode")}</div>
      <Segmented
        ariaLabel={t("common.updateMode")}
        value={value}
        onChange={onChange}
        options={[
          { value: "auto", label: t("common.modeShort.auto") },
          { value: "proxy", label: t("common.modeShort.proxy") },
          { value: "direct", label: t("common.modeShort.direct") },
        ]}
      />
      <div className="hint" style={{ marginTop: 6 }}>
        {full[value]}
      </div>
    </div>
  );
}
