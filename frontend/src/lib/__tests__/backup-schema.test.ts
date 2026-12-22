import { describe, expect, it } from "vitest";
import { AppStateSchema } from "../../generated/schemas";
import { BackupSchema } from "../backup-schema";

// What the first Backup screen exported: profiles with every field at the top level.
const flat = {
  protocol: "trojan",
  id: "t1",
  remarks: "Home",
  groupId: "g-main",
  address: "ex.com",
  port: 443,
  network: "tcp",
  security: "tls",
  sni: "ex.com",
  password: "pw",
};
const v0Backup = {
  profiles: [flat],
  groups: [{ id: "g-main", name: "Main" }],
  subscriptions: [],
  settings: {},
  activeId: "t1",
};

describe("BackupSchema", () => {
  it("passes profiles of an older shape through to the backend", () => {
    expect(AppStateSchema.safeParse(v0Backup).success).toBe(false);
    const parsed = BackupSchema.safeParse(v0Backup);
    expect(parsed.success && parsed.data.profiles).toEqual([flat]);
  });

  it("accepts old and new proxy-group membership shapes and lets the backend migrate them", () => {
    const group = {
      id: "pg1",
      name: "G",
      engine: "xray",
      origin: { kind: "user" },
      mode: "manual",
      members: [],
      selectedMemberKey: null,
    };
    expect(
      BackupSchema.safeParse({
        ...v0Backup,
        proxyGroups: [
          { ...group, membership: { kind: "folder", folderId: "g-main", filter: null } },
          {
            ...group,
            id: "pg2",
            membership: { kind: "dynamic", folderIds: ["g-main"], subIds: ["s1"], filter: "NL" },
          },
        ],
      }).success,
    ).toBe(true);
  });

  it("refuses a malformed outer proxy-group record or membership", () => {
    const group = { id: "pg1", name: "G", engine: "xray", mode: "manual" };
    expect(BackupSchema.safeParse({ ...v0Backup, proxyGroups: [null] }).success).toBe(false);
    expect(
      BackupSchema.safeParse({ ...v0Backup, proxyGroups: [{ ...group, membership: "folder" }] })
        .success,
    ).toBe(false);
  });

  it("keeps a legacy membership's single-source keys for the backend migration", () => {
    const parsed = BackupSchema.safeParse({
      ...v0Backup,
      proxyGroups: [
        {
          id: "pg1",
          name: "G",
          engine: "xray",
          mode: "manual",
          membership: { kind: "folder", folderId: "g-main", filter: null },
        },
      ],
    });
    expect(parsed.success).toBe(true);
    expect(parsed.success && parsed.data.proxyGroups?.[0].membership).toEqual({
      kind: "folder",
      folderId: "g-main",
      filter: null,
    });
  });

  it("still refuses a document that isn't a backup", () => {
    expect(BackupSchema.safeParse({ profiles: [flat] }).success).toBe(false);
    expect(BackupSchema.safeParse({ ...v0Backup, groups: "Main" }).success).toBe(false);
  });
});
