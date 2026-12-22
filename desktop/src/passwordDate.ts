import type { PasswordDate } from "./types";

export function passwordDateLabel(date: PasswordDate | null | undefined) {
  if (!date) return "Saved password date";
  return date.kind === "tracked_since"
    ? "Tracked since"
    : "Saved password updated";
}
