import { useEffect, useState } from "react";
import type { Operation, Summary } from "./types";

type ReuseEntry = Pick<Summary, "id" | "title">;
type Report =
  | { state: "loading" }
  | { state: "error" }
  | { state: "ready"; groups: ReuseEntry[][] };

export default function PasswordHealthPanel({
  busy,
  run,
  open,
  onLocked,
}: {
  busy: boolean;
  run: (op: Operation) => Promise<unknown>;
  open: (row: ReuseEntry) => void;
  onLocked: (error: "Locked") => void;
}) {
  const [report, setReport] = useState<Report>({ state: "loading" });
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let current = true;
    void run({ kind: "password_reuse" })
      .then((groups) => {
        if (current)
          setReport({ state: "ready", groups: groups as ReuseEntry[][] });
      })
      .catch((error) => {
        if (!current) return;
        if (error === "Locked") onLocked(error);
        else setReport({ state: "error" });
      });
    return () => {
      current = false;
    };
  }, [attempt, onLocked, run]);

  return (
    <div className="panel">
      <h1>Password Health</h1>
      <p className="health-intro">
        Find logins that share a password. Checks run on this device.
      </p>
      <section
        className="settings-card health-report"
        aria-labelledby="reused-passwords"
      >
        <header>
          <h2 id="reused-passwords">Reused passwords</h2>
          {report.state === "loading" ? (
            <p className="muted" role="status">
              Checking for reused passwords…
            </p>
          ) : report.state === "error" ? (
            <>
              <p role="alert">Couldn’t check for reused passwords.</p>
              <button
                type="button"
                disabled={busy}
                onClick={() => {
                  setReport({ state: "loading" });
                  setAttempt((value) => value + 1);
                }}
              >
                Try again
              </button>
            </>
          ) : (
            <p className="muted" role="status">
              {report.groups.length === 0
                ? "No reused passwords found."
                : `${report.groups.reduce((total, group) => total + group.length, 0)} records share ${report.groups.length} ${report.groups.length === 1 ? "password" : "passwords"}.`}
            </p>
          )}
        </header>
        {report.state === "ready" &&
          report.groups.map((group) => {
            const heading = `reuse-${group[0].id}`;
            return (
              <section
                key={heading}
                className="health-group"
                aria-labelledby={heading}
              >
                <h3 id={heading}>Shared by {group.length} records</h3>
                <ul>
                  {group.map((row) => (
                    <li key={row.id}>
                      <button
                        className="health-row"
                        type="button"
                        aria-label={`Open ${row.title}`}
                        disabled={busy}
                        onClick={() => open(row)}
                      >
                        <strong>{row.title}</strong>
                        <span>Open record</span>
                        <svg
                          viewBox="0 0 24 24"
                          fill="none"
                          stroke="currentColor"
                          strokeWidth="2"
                          aria-hidden="true"
                        >
                          <path d="m9 6 6 6-6 6" />
                        </svg>
                      </button>
                    </li>
                  ))}
                </ul>
              </section>
            );
          })}
      </section>
    </div>
  );
}
