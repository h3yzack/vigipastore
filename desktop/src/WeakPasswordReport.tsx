import {
  usePasswordHealthReport,
  type HealthActions,
  type HealthRecord,
} from "./usePasswordHealthReport";

const reasonLabels = {
  common: "Common password",
  very_short: "Very short password",
} as const;

type Finding = HealthRecord & { reasons: (keyof typeof reasonLabels)[] };

export default function WeakPasswordReport(actions: HealthActions) {
  const { report, retry } = usePasswordHealthReport<Finding[]>(
    "weak_passwords",
    actions,
  );
  const rows = report.state === "ready" ? report.rows : [];
  return (
    <section
      className="settings-card health-report"
      aria-labelledby="weak-passwords"
    >
      <header>
        <h2 id="weak-passwords">Weak passwords</h2>
        {report.state === "loading" && (
          <p className="muted" role="status">
            Checking saved passwords…
          </p>
        )}
        {report.state === "error" && (
          <>
            <p role="alert">Couldn’t check saved passwords.</p>
            <button type="button" disabled={actions.busy} onClick={retry}>
              Try again
            </button>
          </>
        )}
        {report.state === "ready" && (
          <p className="muted" role="status">
            {rows.length === 0
              ? "No passwords flagged by these checks."
              : `${rows.length} ${rows.length === 1 ? "record" : "records"} flagged by local checks.`}
          </p>
        )}
      </header>
      {rows.length > 0 && (
        <ul className="password-report-rows">
          {rows.map((row) => (
            <li key={row.id}>
              <button
                type="button"
                className="health-row weak-password-row"
                aria-label={`Open ${row.title}`}
                aria-describedby={`weak-reasons-${row.id}`}
                disabled={actions.busy}
                onClick={() => actions.open(row)}
              >
                <strong>{row.title}</strong>
                <span
                  className="weak-password-reasons"
                  id={`weak-reasons-${row.id}`}
                >
                  {row.reasons.map((reason) => (
                    <span key={reason}>{reasonLabels[reason]}</span>
                  ))}
                </span>
                <span>Open record ›</span>
              </button>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
