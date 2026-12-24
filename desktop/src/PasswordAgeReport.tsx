import LocalDateTime from "./LocalDateTime";
import { passwordDateLabel } from "./passwordDate";
import type { PasswordDate } from "./types";
import {
  usePasswordHealthReport,
  type HealthActions,
  type HealthRecord,
} from "./usePasswordHealthReport";

type AgeEntry = HealthRecord & { passwordDate: PasswordDate | null };
export type AgeSort = "oldest" | "newest";

export default function PasswordAgeReport({
  sort,
  setSort,
  ...actions
}: HealthActions & { sort: AgeSort; setSort: (sort: AgeSort) => void }) {
  const { report, retry } = usePasswordHealthReport<AgeEntry[]>(
    "password_age",
    actions,
  );
  const rows = report.state === "ready" ? report.rows : [];
  const byTitle = (a: AgeEntry, b: AgeEntry) =>
    a.title.localeCompare(b.title) || a.id.localeCompare(b.id);
  const direction = sort === "oldest" ? 1 : -1;
  const dated = rows
    .filter((row) => row.passwordDate !== null)
    .sort(
      (a, b) =>
        direction * ((a.passwordDate?.at ?? 0) - (b.passwordDate?.at ?? 0)) ||
        byTitle(a, b),
    );
  const unknown = rows.filter((row) => !row.passwordDate).sort(byTitle);

  const entries = (records: AgeEntry[]) => (
    <ul className="password-report-rows">
      {records.map((row) => (
        <li key={row.id}>
          <button
            type="button"
            className="health-row password-age-row"
            aria-label={`Open ${row.title}`}
            disabled={actions.busy}
            onClick={() => actions.open(row)}
          >
            <strong>{row.title}</strong>
            <span className="password-age-date">
              <small>{passwordDateLabel(row.passwordDate)}</small>
              {row.passwordDate ? (
                <LocalDateTime value={row.passwordDate.at} dateOnly />
              ) : (
                "Unknown"
              )}
            </span>
            <span>Open record ›</span>
          </button>
        </li>
      ))}
    </ul>
  );
  return (
    <section
      className="settings-card health-report"
      aria-labelledby="password-age"
    >
      <header className="password-age-header">
        <h2 id="password-age">Password age</h2>
        {dated.length > 0 && (
          <label>
            Sort by
            <select
              value={sort}
              onChange={(event) =>
                setSort(event.target.value === "newest" ? "newest" : "oldest")
              }
            >
              <option value="oldest">Oldest first</option>
              <option value="newest">Newest first</option>
            </select>
          </label>
        )}
      </header>
      {report.state === "loading" && (
        <p className="password-age-feedback muted" role="status">
          Checking saved password dates…
        </p>
      )}
      {report.state === "error" && (
        <div className="password-age-feedback">
          <p role="alert">Couldn’t check saved password dates.</p>
          <button type="button" disabled={actions.busy} onClick={retry}>
            Try again
          </button>
        </div>
      )}
      {report.state === "ready" && rows.length === 0 && (
        <p className="password-age-feedback muted" role="status">
          No records with saved passwords.
        </p>
      )}
      {dated.length > 0 && entries(dated)}
      {unknown.length > 0 && (
        <section aria-labelledby="password-date-unavailable">
          <h3 className="password-age-unknown" id="password-date-unavailable">
            Date unavailable
          </h3>
          {entries(unknown)}
        </section>
      )}
    </section>
  );
}
