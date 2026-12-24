import { closestCenter, DndContext, type DragEndEvent } from "@dnd-kit/core";
import { SortableContext, verticalListSortingStrategy } from "@dnd-kit/sortable";
import { lazy, Suspense, useEffect, useRef, useState } from "react";
import {
  Icon,
  IconBtn,
  Sheet,
  Sortable,
  type SortableBindings,
  useSortableSensors,
  useTransientOrder,
} from "../../components";
import type { Group } from "../../generated/bindings";
import { useFormatters, useT } from "../../i18n";
import { useAppStore } from "../../store/useAppStore";
import { resolveRuleMove } from "../routes/ruleMove";

const DeleteGroupDialog = lazy(() =>
  import("./DeleteGroupDialog").then((module) => ({ default: module.DeleteGroupDialog })),
);

export function ManageGroupsSheet({ open, onClose }: { open: boolean; onClose: () => void }) {
  const t = useT();
  const { formatList } = useFormatters();
  const groups = useAppStore((s) => s.groups);
  const subscriptions = useAppStore((s) => s.subscriptions);
  const profiles = useAppStore((s) => s.profiles);
  const activeId = useAppStore((s) => s.activeId);
  const addGroup = useAppStore((s) => s.addGroup);
  const renameGroup = useAppStore((s) => s.renameGroup);
  const removeGroup = useAppStore((s) => s.removeGroup);
  const moveGroup = useAppStore((s) => s.moveGroup);
  const stateRevision = useAppStore((s) => s.stateRevision);

  const sensors = useSortableSensors();

  const [newName, setNewName] = useState("");
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editingName, setEditingName] = useState("");
  const [confirmDel, setConfirmDel] = useState<Group | null>(null);
  const editRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (editingId) editRef.current?.focus();
  }, [editingId]);

  const activeGroupId = profiles.find((p) => p.meta.id === activeId)?.meta.groupId ?? null;
  const countOf = (id: string) => profiles.filter((p) => p.meta.groupId === id).length;
  const subsOf = (id: string) =>
    subscriptions.filter((s) => s.groupId === id).map((s) => s.remarks);
  // The rows keep the dropped order while the backend answers; the projection
  // holds ids, so a rename or a group added elsewhere still shows through.
  // g-main stays pinned visually, even in legacy snapshots where it is not first.
  const mainGroup = groups.find((g) => g.id === "g-main");
  const movableGroups = groups.filter((g) => g.id !== "g-main");
  const order = useTransientOrder(movableGroups, (g) => g.id, "folders");
  const { locked, items: sortableGroups } = order;
  const sortableIds = sortableGroups.map((g) => g.id);
  const dragBase = useRef<{ ids: string[]; revision: number } | null>(null);

  function onDragStart() {
    dragBase.current = locked ? null : { ids: sortableIds, revision: stateRevision };
  }

  function createGroup() {
    const name = newName.trim();
    if (name && order.run(() => addGroup(name))) setNewName("");
  }

  function commitEdit(id: string) {
    const name = editingName.trim();
    if (name) order.run(() => renameGroup(id, name));
    setEditingId(null);
  }

  function onDragEnd({ active, over }: DragEndEvent) {
    const base = dragBase.current;
    dragBase.current = null;
    if (locked || !over || !base) return;
    const move = resolveRuleMove(
      base,
      { ids: sortableIds, revision: stateRevision },
      String(active.id),
      String(over.id),
    );
    if (!move) return;
    order.move(move.from, move.to, () =>
      moveGroup(String(active.id), move.placement, base.revision),
    );
  }

  function renderRow(group: Group, bindings?: SortableBindings) {
    const isEditing = editingId === group.id;
    return (
      <div
        className={`list-row${bindings?.isDragging ? " dragging" : ""}`}
        ref={bindings?.setNodeRef}
        style={bindings?.style}
      >
        {bindings ? (
          <span
            className="lr-drag"
            title={t("profiles.groups.reorder")}
            {...bindings.attributes}
            {...bindings.listeners}
          >
            <Icon name="drag_indicator" />
          </span>
        ) : (
          <span className="lr-drag" aria-hidden="true" />
        )}
        <div className="lr-icon">
          <Icon name="folder" />
        </div>
        <div className="lr-main">
          {isEditing ? (
            <input
              ref={editRef}
              className="group-rename-input"
              disabled={locked}
              value={editingName}
              onChange={(e) => setEditingName(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") commitEdit(group.id);
                // Cancel the inline rename without bubbling to the sheet's Escape-close.
                if (e.key === "Escape") {
                  e.preventDefault();
                  setEditingId(null);
                }
              }}
              onBlur={() => commitEdit(group.id)}
            />
          ) : (
            <>
              <div className="lr-title">{group.name}</div>
              <div className="lr-sub">
                {t("profiles.groups.count", { count: countOf(group.id) })}
                {subsOf(group.id).length > 0 &&
                  ` · ${t("profiles.groups.fromSubs", { names: formatList(subsOf(group.id)) })}`}
              </div>
            </>
          )}
        </div>
        {isEditing ? (
          <IconBtn
            name="check"
            disabled={locked}
            sm
            title={t("profiles.renameGroup")}
            onClick={() => commitEdit(group.id)}
          />
        ) : (
          <IconBtn
            name="edit"
            disabled={locked}
            sm
            title={t("profiles.renameGroup")}
            onClick={() => {
              setEditingId(group.id);
              setEditingName(group.name);
            }}
          />
        )}
        {!isEditing &&
          group.id !== "g-main" &&
          (group.id === activeGroupId ? (
            <span
              className="lr-lock"
              role="img"
              title={t("profiles.groups.lockedActive")}
              aria-label={t("profiles.groups.lockedActive")}
            >
              <Icon name="lock" />
            </span>
          ) : (
            <IconBtn
              name="delete"
              disabled={locked}
              sm
              title={t("profiles.removeGroup")}
              onClick={() => setConfirmDel(group)}
            />
          ))}
      </div>
    );
  }

  return (
    <Sheet open={open} title={t("profiles.groups.title")} onClose={onClose}>
      <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
        <input
          className="input"
          value={newName}
          disabled={locked}
          placeholder={t("profiles.groups.newPlaceholder")}
          onChange={(e) => setNewName(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") createGroup();
          }}
          style={{ flex: 1, fontFamily: "var(--font-ui)" }}
        />
        <IconBtn
          name="add"
          title={t("profiles.add.newGroup")}
          disabled={locked}
          onClick={createGroup}
        />
      </div>

      <DndContext
        sensors={sensors}
        collisionDetection={closestCenter}
        onDragStart={onDragStart}
        onDragCancel={() => {
          dragBase.current = null;
        }}
        onDragEnd={onDragEnd}
      >
        <SortableContext items={sortableIds} strategy={verticalListSortingStrategy}>
          {mainGroup && <div key={mainGroup.id}>{renderRow(mainGroup)}</div>}
          {sortableGroups.map((group) => (
            <Sortable key={group.id} id={group.id} disabled={locked}>
              {(bindings) => renderRow(group, bindings)}
            </Sortable>
          ))}
        </SortableContext>
      </DndContext>

      <Suspense fallback={null}>
        <DeleteGroupDialog
          group={confirmDel}
          count={confirmDel ? countOf(confirmDel.id) : 0}
          subs={confirmDel ? subsOf(confirmDel.id) : []}
          onClose={() => setConfirmDel(null)}
          onConfirm={(group) => {
            if (order.run(() => removeGroup(group.id))) setConfirmDel(null);
          }}
        />
      </Suspense>
    </Sheet>
  );
}
