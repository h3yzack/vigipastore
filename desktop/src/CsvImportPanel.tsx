import { useEffect, useRef, useState } from "react";
import type { Work } from "./types";

type PreviewRow = { row: number } & (
  | { title: string; username: string; hasPassword: boolean; error?: never }
  | { error: string }
);

type Preview = {
  draft: number;
  fileName: string;
  rows: PreviewRow[];
};

const fileErrors: Record<string, string> = {
  CsvUnreadable:
    "Couldn’t read this CSV file. Check that it is accessible and try again.",
  CsvLimit: "This CSV exceeds 8 MiB or 2,000 data rows. Choose a smaller file.",
  CsvEncoding: "Save this CSV as UTF-8 and choose the file again.",
  CsvHeaders:
    "This CSV is missing the required headers. Check the format below and choose the file again.",
  CsvMalformed:
    "This CSV contains malformed quoting or line endings. Correct the file and try again.",
};

const rowErrors: Record<string, string> = {
  TitleRequired: "Title required",
  ColumnCount: "Expected five columns",
  RecordTooLarge: "Record is too large",
  InvalidText: "Invalid text",
};

function recordCount(count: number) {
  return `${count} ${count === 1 ? "record" : "records"}`;
}

export default function CsvImportPanel({
  vaultName,
  available,
  unavailableReason,
  onRefresh,
  busy,
  run,
  perform,
}: Pick<Work, "busy" | "run" | "perform"> & {
  vaultName: string;
  available: boolean;
  unavailableReason?: string | null;
  onRefresh: () => Promise<void>;
}) {
  const [review, setReview] = useState<Preview | null>(null);
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [completed, setCompleted] = useState<number | null>(null);
  const [fileError, setFileError] = useState("");
  const reviewHeading = useRef<HTMLHeadingElement>(null);
  const draft = useRef<number | null>(null);
  const selectAll = useRef<HTMLInputElement>(null);
  const validRows = review?.rows.filter((row) => !row.error) ?? [];

  useEffect(() => {
    if (selectAll.current) {
      selectAll.current.indeterminate =
        selected.size > 0 && selected.size < validRows.length;
    }
  }, [selected.size, validRows.length]);

  useEffect(() => {
    if (review) reviewHeading.current?.focus();
  }, [review]);

  useEffect(
    () => () => {
      if (draft.current !== null) {
        void run({ kind: "csv_cancel", draft: draft.current }).catch(() => {});
      }
    },
    [run],
  );

  if (!available) {
    return (
      <section className="settings-card" aria-labelledby="csv-title">
        <h2 id="csv-title">Import from CSV</h2>
        <p>
          {unavailableReason === "CsvSyncUnavailable"
            ? "This vault has been set up for Wi-Fi sync. To import a CSV, switch to a vault that has never been set up for sync."
            : "CSV import is unavailable for this vault. Check that the vault is unlocked and its protected storage is available."}
        </p>
      </section>
    );
  }

  if (completed !== null) {
    return (
      <section className="settings-card csv-import" aria-labelledby="csv-title">
        <h2 id="csv-title">Import complete</h2>
        <p role="status">
          {recordCount(completed)} added to {vaultName}.
        </p>
        <p className="settings-note">
          Your original CSV is still on disk and can contain readable passwords.
        </p>
        <button
          type="button"
          disabled={busy}
          onClick={() => setCompleted(null)}
        >
          Import another file
        </button>
      </section>
    );
  }

  if (!review) {
    return (
      <section className="settings-card csv-import" aria-labelledby="csv-title">
        <h2 id="csv-title">Import from CSV</h2>
        <p className="muted">
          Review and add login records to <strong>{vaultName}</strong>.
        </p>
        <p className="settings-note">
          CSV files can contain readable passwords. Keep the original file
          somewhere private until you’re done.
        </p>
        {fileError && (
          <p className="csv-file-error" role="alert">
            {fileError}
          </p>
        )}
        <div className="actions">
          <button
            type="button"
            className="primary"
            disabled={busy}
            onClick={() =>
              void perform(async () => {
                setFileError("");
                try {
                  const next = (await run({ kind: "csv_preview" })) as Preview;
                  draft.current = next.draft;
                  setSelected(
                    new Set(
                      next.rows
                        .filter((row) => !row.error)
                        .map((row) => row.row),
                    ),
                  );
                  setReview(next);
                } catch (failure) {
                  if (failure === "Cancelled") return;
                  if (
                    typeof failure === "string" &&
                    Object.hasOwn(fileErrors, failure)
                  ) {
                    setFileError(fileErrors[failure]);
                  } else {
                    throw failure;
                  }
                }
              })
            }
          >
            Choose CSV file…
          </button>
        </div>
        <details className="csv-format">
          <summary>View CSV format</summary>
          <p>
            Use a UTF-8, comma-separated file with these headers. Title is
            required for each record.
          </p>
          <pre>title,username,password,website,notes</pre>
        </details>
      </section>
    );
  }

  const errorCount = review.rows.length - validRows.length;
  return (
    <section className="settings-card csv-import" aria-labelledby="csv-title">
      <h2 id="csv-title" ref={reviewHeading} tabIndex={-1}>
        Review CSV import
      </h2>
      <p className="muted">
        {review.fileName} · Import into <strong>{vaultName}</strong>
      </p>
      <p>
        {review.rows.length
          ? `${validRows.length} ready to import · ${errorCount} needs attention`
          : "This file contains no records."}
      </p>
      <p className="settings-note">
        Selected records will be added as new entries. Existing records stay
        intact.
      </p>
      {review.rows.length > 0 && (
        <div
          className="csv-review-table"
          tabIndex={0}
          role="region"
          aria-label="CSV import preview"
        >
          <table>
            <thead>
              <tr>
                <th scope="col">
                  <input
                    ref={selectAll}
                    type="checkbox"
                    aria-label="Select all valid rows"
                    checked={
                      validRows.length > 0 && selected.size === validRows.length
                    }
                    disabled={busy || !validRows.length}
                    onChange={(event) =>
                      setSelected(
                        new Set(
                          event.target.checked
                            ? validRows.map((row) => row.row)
                            : [],
                        ),
                      )
                    }
                  />
                </th>
                <th scope="col">Row</th>
                <th scope="col">Title</th>
                <th scope="col">Username</th>
                <th scope="col">Password</th>
                <th scope="col">Status</th>
              </tr>
            </thead>
            <tbody>
              {review.rows.map((row) =>
                row.error !== undefined ? (
                  <tr key={row.row}>
                    <td>
                      <input
                        type="checkbox"
                        disabled
                        aria-label={`Row ${row.row} cannot be imported`}
                      />
                    </td>
                    <td>{row.row}</td>
                    <td>—</td>
                    <td>—</td>
                    <td>—</td>
                    <td className="csv-invalid">
                      {rowErrors[row.error] ?? "Invalid row"}
                    </td>
                  </tr>
                ) : (
                  <tr key={row.row}>
                    <td>
                      <input
                        type="checkbox"
                        checked={selected.has(row.row)}
                        disabled={busy}
                        aria-label={`Include row ${row.row}, ${row.title}`}
                        onChange={(event) => {
                          const checked = event.target.checked;
                          setSelected((previous) => {
                            const next = new Set(previous);
                            if (checked) next.add(row.row);
                            else next.delete(row.row);
                            return next;
                          });
                        }}
                      />
                    </td>
                    <td>{row.row}</td>
                    <td>{row.title}</td>
                    <td>{row.username || "—"}</td>
                    <td>
                      {row.hasPassword ? (
                        <>
                          <span className="csv-mask" aria-hidden="true">
                            ••••••••
                          </span>
                          <span className="sr-only">Hidden</span>
                        </>
                      ) : (
                        "—"
                      )}
                    </td>
                    <td>Ready</td>
                  </tr>
                ),
              )}
            </tbody>
          </table>
        </div>
      )}
      <div className="csv-selection-footer">
        <span role="status">{selected.size} selected</span>
        <div className="actions">
          <button
            type="button"
            disabled={busy}
            onClick={() =>
              void perform(async () => {
                await run({ kind: "csv_cancel", draft: review.draft });
                draft.current = null;
                setReview(null);
                setSelected(new Set());
              })
            }
          >
            Cancel
          </button>
          <button
            type="button"
            className="primary"
            disabled={busy || !selected.size}
            onClick={() =>
              void perform(async () => {
                const count = (await run({
                  kind: "csv_commit",
                  draft: review.draft,
                  rows: [...selected],
                })) as number;
                draft.current = null;
                setReview(null);
                setSelected(new Set());
                setCompleted(count);
                await onRefresh();
              })
            }
          >
            Import {recordCount(selected.size)}
          </button>
        </div>
      </div>
    </section>
  );
}
