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
  const reorderGroups = useAppStore((s) => s.reorderGroups);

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
  const order = useTransientOrder(groups, (g) => g.id, "folders");
  const { locked, reorderBlocked, items: orderedGroups } = order;
  // g-main stays pinned at the top and out of the sortable set.
  const mainGroup = orderedGroups.find((g) => g.id === "g-main");
  const sortableGroups = orderedGroups.filter((g) => g.id !== "g-main");
  const sortableIds = sortableGroups.map((g) => g.id);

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
    if (reorderBlocked || !over || active.id === over.id) return;
    // Canonical indices: a reorder is relative, and a second drop while one is
    // pending is refused instead of being compounded onto it.
    const from = groups.findIndex((g) => g.id === active.id);
    const to = groups.findIndex((g) => g.id === over.id);
    if (from === -1 || to === -1) return;
    order.move(from, to, () => reorderGroups(from, to));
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

      <DndContext sensors={sensors} collisionDetection={closestCenter} onDragEnd={onDragEnd}>
        <SortableContext items={sortableIds} strategy={verticalListSortingStrategy}>
          {mainGroup && <div key={mainGroup.id}>{renderRow(mainGroup)}</div>}
          {sortableGroups.map((group) => (
            <Sortable key={group.id} id={group.id} disabled={reorderBlocked}>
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
