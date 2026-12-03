import type { Subscription } from "../../lib/bridge";

/** The name the edit sheet saves and whether the user typed it. An untouched name
 *  goes back as it was opened, so the save leaves the stored one alone and a
 *  provider title that arrived meanwhile stands. */
export function savedName(
  typed: string,
  opened: Subscription | null,
  name: string,
  defaultName: string,
): Pick<Subscription, "remarks" | "manualTitle"> {
  if (opened && typed === opened.remarks)
    return { remarks: opened.remarks, manualTitle: opened.manualTitle };
  const own = typed.trim();
  // A name the user typed survives the provider's title; the default does not.
  return { remarks: name, manualTitle: own !== "" && own !== defaultName };
}

/** Run an async sheet action exclusively across `actionRef`, keeping `setBusy`
 *  true for the entire run and clearing state only while `sessionRef` matches. */
export async function runExclusiveSessionAction(
  actionRef: { current: boolean },
  sessionRef: { current: number },
  setBusy: (busy: boolean) => void,
  fn: (isCurrent: () => boolean) => Promise<void>,
): Promise<boolean> {
  if (actionRef.current) return false;
  const session = sessionRef.current;
  const isCurrent = () => session === sessionRef.current;
  actionRef.current = true;
  setBusy(true);
  try {
    await fn(isCurrent);
    return true;
  } finally {
    if (isCurrent()) {
      actionRef.current = false;
      setBusy(false);
    }
  }
}

/** Complete a subscription editor save without closing a newer editor session
 *  if the user cancelled and reopened the sheet while the save was in flight. */
export async function saveSubEditorSession({
  editSessionRef,
  isNew,
  save,
  closeEditor,
  closeAddSheet,
  onSaved,
  onError,
}: {
  editSessionRef: { current: number };
  isNew: boolean;
  save: () => Promise<void>;
  closeEditor: () => void;
  closeAddSheet: () => void;
  onSaved: () => void;
  onError: (e: unknown) => void;
}): Promise<void> {
  const session = editSessionRef.current;
  try {
    await save();
  } catch (e) {
    onError(e);
    return;
  }
  if (editSessionRef.current === session) {
    closeEditor();
    if (isNew) closeAddSheet();
  }
  onSaved();
}
