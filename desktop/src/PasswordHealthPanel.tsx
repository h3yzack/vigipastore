import { useState } from "react";
import PasswordAgeReport, { type AgeSort } from "./PasswordAgeReport";
import {
  usePasswordHealthReport,
  type HealthActions,
  type HealthRecord,
} from "./usePasswordHealthReport";

export default function PasswordHealthPanel({
  syncRevision,
  ...actions
}: HealthActions & { syncRevision: number }) {
  const [view, setView] = useState<"reuse" | "age">("reuse");
  const [sort, setSort] = useState<AgeSort>("oldest");
  return (
    <div className="panel">
      <h1>Password Health</h1>
      <p className="health-intro">
        Review reused passwords and when saved passwords were last updated.
      </p>
      <div
        className="settings-navigation"
        role="group"
        aria-label="Password Health views"
      >
        <button
          type="button"
          aria-pressed={view === "reuse"}
          onClick={() => setView("reuse")}
        >
          Reused passwords
        </button>
        <button
          type="button"
          aria-pressed={view === "age"}
          onClick={() => setView("age")}
        >
          Password age
        </button>
      </div>
      {view === "age" ? (
        <PasswordAgeReport
          key={syncRevision}
          {...actions}
          sort={sort}
          setSort={setSort}
        />
      ) : (
        <ReusedPasswords key={syncRevision} {...actions} />
      )}
    </div>
  );
}

function ReusedPasswords(actions: HealthActions) {
  const { report, retry } = usePasswordHealthReport<HealthRecord[][]>(
    "password_reuse",
    actions,
  );
  const { busy, open } = actions;
  return (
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
            <button type="button" disabled={busy} onClick={retry}>
              Try again
            </button>
          </>
        ) : (
          <p className="muted" role="status">
            {report.rows.length === 0
              ? "No reused passwords found."
              : `${report.rows.reduce((total, group) => total + group.length, 0)} records share ${report.rows.length} ${report.rows.length === 1 ? "password" : "passwords"}.`}
          </p>
        )}
      </header>
      {report.state === "ready" &&
        report.rows.map((group) => {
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
  );
}
