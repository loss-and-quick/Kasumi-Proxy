import { errorMessage, wasReported } from "../../store/errors";

/** Delete a subscription and report it: the toast waits for the removal, stopping a
 *  core left on a deleted profile included, so a failure is never announced as done.
 *  The store reports its own failures (a refused write, a refused stop); only an
 *  unexpected one is said here. */
export async function deleteSubscription(
  remove: () => Promise<void>,
  notify: (message: string) => void,
  messages: { deleted: string; error: (error: string) => string },
): Promise<void> {
  try {
    await remove();
  } catch (e) {
    if (!wasReported(e)) notify(messages.error(errorMessage(e)));
    return;
  }
  notify(messages.deleted);
}
