export function canSaveRouteDraft(
  routeId: string | null,
  routeExists: boolean,
  notifyMissing: () => void,
): boolean {
  if (routeId !== null && !routeExists) {
    notifyMissing();
    return false;
  }
  return true;
}
