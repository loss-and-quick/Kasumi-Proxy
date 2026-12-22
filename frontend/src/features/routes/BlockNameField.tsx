import { Field } from "../../components";

export function BlockNameField({
  blockId,
  name,
  revision,
  locked,
  label,
  onRename,
}: {
  blockId: string;
  name: string;
  revision: number;
  locked: boolean;
  label: string;
  onRename: (id: string, name: string, revision: number) => void;
}) {
  return (
    <Field
      key={`${blockId}:${revision}`}
      commitOnBlur
      mono={false}
      label={label}
      value={name}
      readOnly={locked}
      onChange={(next) => {
        if (next.trim() && next.trim() !== name) onRename(blockId, next.trim(), revision);
      }}
    />
  );
}
