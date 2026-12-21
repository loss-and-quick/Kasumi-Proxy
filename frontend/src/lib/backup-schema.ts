import { z } from "zod";
import { AppState_DeserializeSchema, ProxyGroup_DeserializeSchema } from "../generated/schemas";

/** A backup's proxy group: the outer record is real and checked, only its
 *  membership is left raw. An older backup's single-source encoding is folded
 *  into the multi-source one by the backend's schema migration, which needs the
 *  legacy `folderId` / `subId` keys a typed parse would strip. */
const ProxyGroupBackupSchema = ProxyGroup_DeserializeSchema.extend({
  membership: z.unknown().optional(),
});

/** A backup as the import reads it. Its profiles go to the backend unchecked: a
 *  backup can predate the current profile shape, and the backend's migrations
 *  lift an old profile before typing it, leaving out one that still doesn't fit.
 *  Proxy groups keep their outer shape checked for the same migration reason
 *  only their membership is relaxed, so a malformed record (e.g. `null`) is
 *  refused before a Replace import stops the running service. */
export const BackupSchema = AppState_DeserializeSchema.extend({
  profiles: z.array(z.unknown()).optional(),
  proxyGroups: z.array(ProxyGroupBackupSchema).optional(),
});
