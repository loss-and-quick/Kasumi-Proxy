import { z } from "zod";
import { AppState_DeserializeSchema } from "../generated/schemas";

/** A backup as the import reads it. Its profiles go to the backend unchecked: a
 *  backup can predate the current profile shape, and the backend's migrations
 *  lift an old profile before typing it, leaving out one that still doesn't fit.
 *  Proxy groups are unchecked for the same reason: an older backup's
 *  single-source membership is upgraded by the backend's schema migration, so
 *  this pre-flight check must not reject it. */
export const BackupSchema = AppState_DeserializeSchema.extend({
  profiles: z.array(z.unknown()).optional(),
  proxyGroups: z.array(z.unknown()).optional(),
});
