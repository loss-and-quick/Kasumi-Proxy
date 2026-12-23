import { useRef, useState } from "react";
import { Field } from "../../components";

type NameDraft = { blockId: string; initial: string; revision: number; text: string };

export function beginNameDraft(
  current: NameDraft | null,
  blockId: string,
  name: string,
  revision: number,
): NameDraft {
  return current?.blockId === blockId ? current : { blockId, initial: name, revision, text: name };
}

export function nameDraftSubmission(draft: NameDraft) {
  const name = draft.text.trim();
  return name && name !== draft.initial
    ? { id: draft.blockId, name, revision: draft.revision }
    : null;
}

export function BlockNameField({
  blockId,
  name,
  revision,
  locked,
  label,
  onRename,
  onDraftChange,
}: {
  blockId: string;
  name: string;
  revision: number;
  locked: boolean;
  label: string;
  onRename: (
    id: string,
    name: string,
    revision: number,
    onSaved: () => void,
    /** A definite conflict: refresh the draft base to this canonical name/revision. */
    onConflict?: (canonical: { name: string; revision: number }) => void,
  ) => void;
  /** Reports whether an unsaved rename draft exists (parent keeps its sheet open). */
  onDraftChange?: (unsaved: boolean) => void;
}) {
  const [draft, setDraft] = useState<NameDraft | null>(null);
  const draftRef = useRef<NameDraft | null>(null);
  const update = (next: NameDraft | null) => {
    draftRef.current = next;
    setDraft(next);
    onDraftChange?.(next !== null && nameDraftSubmission(next) !== null);
  };
  const begin = () => {
    const next = beginNameDraft(draftRef.current, blockId, name, revision);
    if (next !== draftRef.current) update(next);
    return next;
  };
  const commit = () => {
    const current = draftRef.current;
    if (!current) return;
    const request = nameDraftSubmission(current);
    if (!request) {
      update(null);
      return;
    }
    onRename(
      request.id,
      request.name,
      request.revision,
      () => {
        if (draftRef.current === current) update(null);
      },
      (canonical) => {
        if (draftRef.current === current)
          update({ ...current, initial: canonical.name, revision: canonical.revision });
      },
    );
  };
  return (
    <Field
      mono={false}
      label={label}
      value={draft && draft.blockId === blockId ? draft.text : name}
      readOnly={locked}
      onFocus={begin}
      onChange={(text) => update({ ...begin(), text })}
      onBlur={commit}
      onKeyDown={(event) => {
        if (event.key === "Enter") event.currentTarget.blur();
        if (event.key === "Escape") {
          // Consume the keystroke so the sheet's Escape-close does not also
          // fire: the first Escape cancels the edit, a later one dismisses.
          event.preventDefault();
          update(null);
          event.currentTarget.blur();
        }
      }}
    />
  );
}
