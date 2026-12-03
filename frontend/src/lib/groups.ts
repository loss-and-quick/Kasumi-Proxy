// ============================================================
// src/lib/groups.ts
// Picking a group in a form, where the group may not exist yet.
// ============================================================

import type { Group } from "./bridge";
import { trimRustWhitespace } from "./utils";

export const BASE_GROUP_ID = "g-main";

/** A form's group: one that exists, or one to create when the form is saved.
 *  Creating on save (not when typed) leaves no empty group behind a cancelled form. */
export type GroupChoice = { id: string } | { newName: string };

/** Whether a form can save this choice: a new group needs a name, typed or
 *  suggested. */
export function groupChoiceReady(choice: GroupChoice, suggestedName = ""): boolean {
  return "id" in choice || !!(choice.newName.trim() || suggestedName.trim());
}

/** The group a pending name would land in: an existing one with the same name
 *  (trimmed and case-insensitive, the match the backend's group creation uses), so
 *  saving twice doesn't make twins. */
export function groupNamed(groups: Group[], name: string): Group | undefined {
  const key = trimRustWhitespace(name).toLowerCase();
  return key ? groups.find((g) => trimRustWhitespace(g.name).toLowerCase() === key) : undefined;
}

/** A subscription's default name: the host it's fetched from. */
export function hostOf(url: string): string {
  const trimmed = url.trim();
  try {
    return new URL(trimmed).hostname || trimmed;
  } catch {
    return trimmed;
  }
}
