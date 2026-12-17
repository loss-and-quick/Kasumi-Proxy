import {
  createContext,
  type ReactNode,
  type RefObject,
  useCallback,
  useContext,
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
} from "react";
import { createPortal } from "react-dom";
import { useT } from "../i18n";
import { registerSheet, useIsTopSheet } from "../lib/sheetPresence";
import { useEscapeToClose } from "../lib/useEscapeToClose";
import { useSwipeDownToDismiss } from "../lib/useSwipeDownToDismiss";
import type { ToastItem } from "../store/useAppStore";
import { Icon, IconBtn } from "./icons";

function Scrim({ onClose, leaving }: { onClose: () => void; leaving?: boolean }) {
  const t = useT();
  return (
    <button
      type="button"
      className={`scrim${leaving ? " leaving" : ""}`}
      aria-label={t("common.close")}
      onClick={onClose}
      style={{ appearance: "none", border: "none", padding: 0 }}
    />
  );
}

/** Elements a sheet may hand keyboard focus to (the focus-trap cycle). */
const FOCUSABLE =
  'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

/** The sheet a component renders inside, for {@link BesideSheet}. */
const SheetHost = createContext<RefObject<HTMLDivElement | null> | null>(null);

/**
 * Renders a sheet opened from inside another sheet next to it rather than in
 * it: the host's transform would pin the child to the host's box, and the host
 * hiding behind the new top sheet would take the child along.
 */
export function BesideSheet({ children }: { children: ReactNode }) {
  const host = useContext(SheetHost);
  const [target, setTarget] = useState<Element | null>(null);
  useLayoutEffect(() => setTarget(host?.current?.parentElement ?? null), [host]);
  if (!host) return <>{children}</>;
  return target ? createPortal(children, target) : null;
}

export const Sheet = ({
  open,
  title,
  onClose,
  children,
  headRight,
  beforeClose,
  full,
}: {
  open: boolean;
  title?: ReactNode;
  onClose: () => void;
  children: ReactNode;
  headRight?: ReactNode;
  /** Asked before any close (swipe, scrim, Escape, ✕); false keeps the sheet open. */
  beforeClose?: () => boolean | Promise<boolean>;
  /** Keep the full height, so filtering a long list doesn't resize the sheet. */
  full?: boolean;
}) => {
  const t = useT();
  const sheetRef = useRef<HTMLDivElement>(null);
  // Names the dialog for assistive tech from the visible sheet title.
  const titleId = useId();
  // Play an exit animation before unmounting so every close path
  // (swipe, close button, scrim) slides out instead of popping.
  const [closing, setClosing] = useState(false);
  const beforeCloseRef = useRef(beforeClose);
  beforeCloseRef.current = beforeClose;
  const requestClose = useCallback(async () => {
    const ask = beforeCloseRef.current;
    if (ask && !(await ask())) return;
    // A slide-in still running holds the transform, so the slide-out would never
    // run, nor end and unmount the sheet. Finish it and let the style settle
    // first, so the slide-out starts from the open position.
    const el = sheetRef.current;
    const running = el?.getAnimations?.() ?? [];
    if (el && running.length) {
      for (const a of running) a.finish();
      getComputedStyle(el).transform;
    }
    setClosing(true);
  }, []);
  const swipe = useSwipeDownToDismiss(sheetRef, requestClose);

  // Track registration in the central sheet stack.
  const [sheetId, setSheetId] = useState<string | null>(null);
  useEffect(() => {
    if (!open) {
      setSheetId(null);
      return;
    }
    const reg = registerSheet();
    setSheetId(reg.id);
    return reg.release;
  }, [open]);

  const isTop = useIsTopSheet(sheetId);

  // Focus enters the top sheet when it opens and returns to whatever held it
  // before on close: a dialog that leaves focus behind is unreachable by
  // keyboard. Restoration is tied to `open` only, so a child sheet stacking
  // above and closing again does not steal focus back.
  useEffect(() => {
    if (!open) return;
    const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    return () => opener?.focus({ preventScroll: true });
  }, [open]);
  useEffect(() => {
    if (!open || !isTop) return;
    const root = sheetRef.current;
    if (root && !root.contains(document.activeElement)) {
      (root.querySelector<HTMLElement>(FOCUSABLE) ?? root).focus({ preventScroll: true });
    }
  }, [open, isTop]);

  // Contain Tab within the top sheet while it is open.
  const trapTab = (e: React.KeyboardEvent) => {
    if (!isTop || e.key !== "Tab") return;
    const root = sheetRef.current;
    if (!root) return;
    const nodes = [...root.querySelectorAll<HTMLElement>(FOCUSABLE)].filter(
      (n) => !n.closest("[inert]"),
    );
    if (nodes.length === 0) {
      e.preventDefault();
      return;
    }
    const first = nodes[0];
    const last = nodes[nodes.length - 1];
    if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first.focus();
    } else if (e.shiftKey && document.activeElement === first) {
      e.preventDefault();
      last.focus();
    }
  };

  // Escape slides the sheet out like every other close path, but only for the top sheet.
  useEscapeToClose(open && isTop, requestClose);

  // Reset the closing flag whenever the sheet (re)opens.
  useEffect(() => {
    if (open) setClosing(false);
  }, [open]);

  const onTransitionEnd = (e: React.TransitionEvent) => {
    if (closing && e.target === e.currentTarget && e.propertyName === "transform") onClose();
  };

  if (!open) return null;
  return (
    <>
      {isTop && <Scrim onClose={() => void requestClose()} leaving={closing} />}
      <div
        ref={sheetRef}
        className={`sheet${full ? " full" : ""}${closing ? " leaving" : ""}${!isTop ? " stacked-behind" : ""}`}
        onTransitionEnd={onTransitionEnd}
        onKeyDown={trapTab}
        role="dialog"
        aria-modal={isTop ? true : undefined}
        aria-labelledby={title !== undefined ? titleId : undefined}
        tabIndex={-1}
        aria-hidden={!isTop}
        inert={sheetId !== null && !isTop}
        style={
          // `leaving` slides fully out; otherwise follow the drag. Disable the
          // transition only mid-drag so the gesture tracks the pointer 1:1.
          closing || swipe.offset
            ? {
                transform: `translateY(${closing ? "100%" : `${swipe.offset}px`})`,
                transition: swipe.dragging ? "none" : undefined,
              }
            : undefined
        }
      >
        <div className="sheet-grab" onPointerDown={swipe.onPointerDown}>
          <div className="sheet-handle" />
          <div className="sheet-head">
            <div className="sheet-title" id={titleId}>
              {title}
            </div>
            {headRight}
            <IconBtn
              name="close"
              sm
              title={t("common.close")}
              onClick={() => void requestClose()}
            />
          </div>
        </div>
        <div className="sheet-body">
          <SheetHost.Provider value={sheetRef}>{children}</SheetHost.Provider>
        </div>
      </div>
    </>
  );
};

export const Dialog = ({
  open,
  icon,
  iconColor,
  title,
  children,
  actions,
  onClose,
}: {
  open: boolean;
  icon?: string;
  iconColor?: { bg: string; fg: string };
  title: ReactNode;
  children: ReactNode;
  actions: ReactNode;
  onClose: () => void;
}) => {
  // Keep the dialog mounted through its exit animation so every close
  // path (scrim, action buttons, parent state) fades out instead of
  // popping. Driven by `open` so parent-owned actions need no wiring.
  const [render, setRender] = useState(open);
  const [closing, setClosing] = useState(false);

  // Freeze the shown content while closing: parents often clear the source
  // (e.g. the selected item) on close, which would otherwise blank the body
  // mid-animation. Keep the last open content until the exit finishes.
  const shown = useRef({ icon, iconColor, title, children, actions });
  if (open) shown.current = { icon, iconColor, title, children, actions };
  const view = shown.current;

  // Escape cancels the dialog (same as the scrim / cancel action).
  useEscapeToClose(open, onClose);

  useEffect(() => {
    if (open) {
      setRender(true);
      setClosing(false);
    } else {
      setClosing((wasClosing) => wasClosing || render);
    }
  }, [open, render]);

  const onAnimationEnd = (e: React.AnimationEvent) => {
    if (closing && e.target === e.currentTarget) {
      setRender(false);
      setClosing(false);
    }
  };

  if (!render) return null;
  return (
    <>
      <Scrim onClose={onClose} leaving={closing} />
      <div className={`dialog${closing ? " leaving" : ""}`} onAnimationEnd={onAnimationEnd}>
        {view.icon && (
          <div
            className="dialog-icon"
            style={{
              background: view.iconColor?.bg || "var(--primary-container)",
              color: view.iconColor?.fg || "var(--on-primary-container)",
            }}
          >
            <Icon name={view.icon} />
          </div>
        )}
        <div className="dialog-title">{view.title}</div>
        <div className="dialog-text">{view.children}</div>
        <div className="dialog-actions">{view.actions}</div>
      </div>
    </>
  );
};

type ToastView = ToastItem & { leaving: boolean };

export const Toaster = ({
  toasts,
  onDismiss,
}: {
  toasts: ToastItem[];
  onDismiss: (id: string) => void;
}) => {
  // Mirror the store queue locally, but keep just-removed toasts around with a
  // `leaving` flag so they can play their exit animation before unmounting.
  const [view, setView] = useState<ToastView[]>([]);

  useEffect(() => {
    setView((prev) => {
      const live = new Set(toasts.map((t) => t.id));
      const next = prev.map((v) => (live.has(v.id) || v.leaving ? v : { ...v, leaving: true }));
      for (const t of toasts) {
        if (!next.some((v) => v.id === t.id)) next.push({ ...t, leaving: false });
      }
      return next;
    });
  }, [toasts]);

  if (!view.length) return null;
  return (
    <div className="snackbar-stack">
      {view.map((item) => (
        <button
          type="button"
          key={item.id}
          className={`snackbar${item.leaving ? " leaving" : ""}`}
          // Tap anywhere (incl. the × affordance) to dismiss.
          onClick={() => onDismiss(item.id)}
          onAnimationEnd={(e) => {
            if (item.leaving && e.target === e.currentTarget) {
              setView((prev) => prev.filter((v) => v.id !== item.id));
            }
          }}
        >
          <span className="snackbar-msg">{item.msg}</span>
          <span className="snackbar-close" aria-hidden="true">
            <Icon name="close" />
          </span>
        </button>
      ))}
    </div>
  );
};
