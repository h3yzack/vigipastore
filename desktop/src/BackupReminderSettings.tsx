import { useEffect, useState } from "react";
import LocalDateTime from "./LocalDateTime";
import type { BackupReminder } from "./types";

export function useBackupReminderDue(dueAt: number | null) {
  const [now, setNow] = useState(Date.now);

  useEffect(() => {
    if (dueAt === null) return;

    let timer: number | undefined;
    const refresh = () => {
      window.clearTimeout(timer);
      if (document.visibilityState === "hidden") return;
      const current = Date.now();
      setNow(current);
      const remaining = dueAt - current;
      // Recheck the system clock while visible and wake at the deadline if nearer.
      timer = window.setTimeout(
        refresh,
        remaining > 0 ? Math.min(remaining, 60_000) : 60_000,
      );
    };

    refresh();
    window.addEventListener("focus", refresh);
    document.addEventListener("visibilitychange", refresh);
    return () => {
      window.clearTimeout(timer);
      window.removeEventListener("focus", refresh);
      document.removeEventListener("visibilitychange", refresh);
    };
  }, [dueAt]);

  return dueAt !== null && now >= dueAt;
}

export default function BackupReminderSettings({
  reminder,
  due,
  unavailable,
  busy,
  save,
}: {
  reminder?: BackupReminder | null;
  due: boolean;
  unavailable?: boolean;
  busy: boolean;
  save: (days: number) => void;
}) {
  const currentDays = reminder?.days ?? 0;
  const [days, setDays] = useState(currentDays);
  return (
    <section
      className="card backup-reminder-settings"
      aria-labelledby="reminder-heading"
    >
      <h2 id="reminder-heading">Backup reminders</h2>
      <p className="muted">
        Get a reminder in the app when this vault is due for a backup.
      </p>
      {unavailable ? (
        <p role="status">Backup reminders are unavailable for this vault.</p>
      ) : (
        <>
          <form
            className="reminder-form"
            onSubmit={(event) => {
              event.preventDefault();
              if (!busy && days !== currentDays) save(days);
            }}
          >
            <label>
              Reminder frequency
              <select
                value={days}
                disabled={busy}
                onChange={(event) => setDays(Number(event.target.value))}
              >
                <option value={0}>Off</option>
                <option value={7}>Every 7 days</option>
                <option value={14}>Every 14 days</option>
                <option value={30}>Every 30 days</option>
              </select>
            </label>
            <button disabled={busy || days === currentDays}>
              Save reminder
            </button>
          </form>
          <p
            className={
              due ? "reminder-status reminder-overdue" : "reminder-status"
            }
            role="status"
          >
            {reminder?.dueAt == null ? (
              "Reminders are off."
            ) : due ? (
              "Backup overdue"
            ) : (
              <>
                Next reminder <LocalDateTime value={reminder.dueAt} />
              </>
            )}
          </p>
        </>
      )}
    </section>
  );
}
