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

/// Whether an element is actually rendered and focusable (attribute
/// selectors alone match display:none inputs, e.g. a hidden file picker).
function isVisible(el: HTMLElement): boolean {
  if (typeof el.checkVisibility === "function") return el.checkVisibility();
  return el.offsetParent !== null;
}

// Confirmation dialogs render at the app root, above every sheet, and own
// keyboard focus while open: sheets suspend their Tab traps meanwhile.
let openDialogs = 0;

/** Contain Tab within `root` (a modal surface): wrap at both edges, pull
 *  focus back when it escaped, and treat the root itself as the backward
 *  wrap point (a click on the title focuses the root). */
function trapTabWithin(root: HTMLElement | null, e: React.KeyboardEvent) {
  if (e.key !== "Tab" || !root) return;
  const nodes = [...root.querySelectorAll<HTMLElement>(FOCUSABLE)].filter(
    (n) => !n.closest("[inert]") && isVisible(n),
  );
  if (nodes.length === 0) {
    e.preventDefault();
    return;
  }
  const first = nodes[0];
  const last = nodes[nodes.length - 1];
  if (!root.contains(document.activeElement)) {
    e.preventDefault();
    first.focus();
  } else if (!e.shiftKey && document.activeElement === last) {
    e.preventDefault();
    first.focus();
  } else if (e.shiftKey && (document.activeElement === first || document.activeElement === root)) {
    e.preventDefault();
    last.focus();
  }
}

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
  // Captured at render (before commit): a descendant's autoFocus, e.g. the
  // picker's search field, focuses during commit and a passive effect would
  // only see that input instead of the trigger.
  const openerRef = useRef<HTMLElement | null>(null);
  const wasOpen = useRef(false);
  // Only captured on opening: the render with open=false runs before the
  // effect cleanup, which must still see the opener it will restore to.
  if (open && !wasOpen.current && typeof document !== "undefined") {
    openerRef.current =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;
  }
  wasOpen.current = open;
  useEffect(() => {
    if (!open) return;
    return () => {
      const opener = openerRef.current;
      if (!opener?.isConnected) return;
      // A stacked parent is still `inert` at this instant (its stack entry
      // releases on a later re-render), and focus into an inert subtree is
      // dropped. Restore after that flush instead, and skip an opener that
      // was removed meanwhile or is still covered.
      setTimeout(() => {
        if (opener.isConnected && !opener.closest("[inert]")) {
          opener.focus({ preventScroll: true });
        }
      }, 0);
    };
  }, [open]);
  // Focus the dialog itself (it announces its accessible name) before paint,
  // rather than its first control (usually Close).
  useLayoutEffect(() => {
    if (!open || !isTop) return;
    const root = sheetRef.current;
    if (root && !root.contains(document.activeElement)) {
      root.focus({ preventScroll: true });
    }
  }, [open, isTop]);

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
        onKeyDown={(e) => {
          // A confirmation dialog above owns focus while it is open.
          if (isTop && openDialogs === 0) trapTabWithin(sheetRef.current, e);
        }}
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

  // Modal ownership over any sheet below: focus enters the dialog, Tab is
  // contained, and focus returns to whatever held it when it closes.
  const dialogRef = useRef<HTMLDivElement>(null);
  const dialogTitleId = useId();
  // Captured at render, like the sheet's: when the dialog first mounts
  // already open, the layout focus effect below runs before any passive
  // effect and would otherwise be captured as the opener.
  const dialogOpener = useRef<HTMLElement | null>(null);
  const dialogWasOpen = useRef(false);
  if (open && !dialogWasOpen.current && typeof document !== "undefined") {
    dialogOpener.current =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;
  }
  dialogWasOpen.current = open;
  useEffect(() => {
    if (!open) return;
    openDialogs += 1;
    return () => {
      const opener = dialogOpener.current;
      openDialogs -= 1;
      setTimeout(() => {
        if (opener?.isConnected && !opener.closest("[inert]")) {
          opener.focus({ preventScroll: true });
        }
      }, 0);
    };
  }, [open]);
  // The dialog body appears one state update after `open` (it stays mounted
  // through its exit animation), so focus is entered on `render`, not `open`.
  useLayoutEffect(() => {
    if (!open || !render) return;
    const root = dialogRef.current;
    (root?.querySelector<HTMLElement>(FOCUSABLE) ?? root)?.focus({ preventScroll: true });
  }, [open, render]);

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
      <div
        ref={dialogRef}
        className={`dialog${closing ? " leaving" : ""}`}
        onAnimationEnd={onAnimationEnd}
        onKeyDown={(e) => trapTabWithin(dialogRef.current, e)}
        role="dialog"
        aria-modal="true"
        aria-labelledby={dialogTitleId}
        tabIndex={-1}
      >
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
        <div className="dialog-title" id={dialogTitleId}>
          {view.title}
        </div>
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
