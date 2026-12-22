import { z } from "zod";
import { AppState_DeserializeSchema, ProxyGroup_DeserializeSchema } from "../generated/schemas";

/** A backup's proxy-group membership: an object with a string `kind` and an
 *  optional string filter, as every version wrote it. Unknown keys pass
 *  through untouched, because an older backup's single-source encoding
 *  (`folderId` / `subId`) is folded into the multi-source one by the backend's
 *  schema migration, which needs those keys a typed parse would strip. */
const ProxyGroupMembershipBackupSchema = z
  .object({
    kind: z.string(),
    filter: z.string().nullable().optional(),
  })
  .passthrough();

/** A backup's proxy group: the outer record and its membership shape are
 *  checked, only the membership's legacy fields are left raw for the
 *  migration. A malformed entry (e.g. `null`) is refused here, before a
 *  Replace import stops the running service. */
const ProxyGroupBackupSchema = ProxyGroup_DeserializeSchema.extend({
  membership: ProxyGroupMembershipBackupSchema.optional(),
});

/** A backup as the import reads it. Its profiles go to the backend unchecked: a
 *  backup can predate the current profile shape, and the backend's migrations
 *  lift an old profile before typing it, leaving out one that still doesn't fit. */
export const BackupSchema = AppState_DeserializeSchema.extend({
  profiles: z.array(z.unknown()).optional(),
  proxyGroups: z.array(ProxyGroupBackupSchema).optional(),
});
