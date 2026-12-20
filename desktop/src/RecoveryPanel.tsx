import { useState } from "react";
import type { Summary, Work } from "./types";
export default function Backup({
  unlocked,
  embedded = false,
  readOnly = false,
  trackingMessage,
  exists,
  onActivate,
  onBack,
  busy,
  run,
  perform,
  notify,
  onRefresh,
}: Work & {
  unlocked: boolean;
  embedded?: boolean;
  readOnly?: boolean;
  trackingMessage?: string;
  exists: boolean;
  onActivate: () => Promise<void>;
  onBack?: () => void;
  onRefresh: () => Promise<void>;
}) {
  const [password, setPassword] = useState(""),
    [recovery, setRecovery] = useState<Summary[] | null>(null),
    [ids, setIds] = useState<string[]>([]),
    [replace, setReplace] = useState(false);
  return (
    <section
      className={
        embedded
          ? "settings-backup"
          : unlocked
            ? "panel"
            : "panel locked-restore"
      }
      aria-label={embedded ? "Backup & restore" : undefined}
    >
      {!unlocked && onBack && (
        <button className="restore-back" disabled={busy} onClick={onBack}>
          ← Back
        </button>
      )}
      {!embedded && (
        <h1>{unlocked ? "Backup & restore" : "Restore vault from backup"}</h1>
      )}
      {unlocked && trackingMessage && <p role="status">{trackingMessage}</p>}
      <p>
        Backups are encrypted and require the master password used when they
        were exported. This cannot reset a forgotten password.
      </p>
      {unlocked && (
        <section className="card">
          <h2>Export encrypted backup</h2>
          <label className="check">
            <input
              type="checkbox"
              checked={replace}
              onChange={(e) => setReplace(e.target.checked)}
            />
            Allow replacing an existing encrypted backup
          </label>
          <button
            disabled={busy}
            onClick={() =>
              void perform(async () => {
                await run({ kind: "export", replace });
                notify("Encrypted backup exported.");
              })
            }
          >
            Choose backup destination
          </button>
        </section>
      )}
      <section className="card">
        <h2>Open recovery copy</h2>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            const pw = password;
            setPassword("");
            void perform(async () => {
              setRecovery(null);
              setIds([]);
              await run({ kind: "recover", password: pw });
              setRecovery((await run({ kind: "recovery_list" })) as Summary[]);
            });
          }}
        >
          <label>
            Backup master password
            <input
              type="password"
              autoComplete="off"
              required
              maxLength={1024}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </label>
          <button disabled={busy}>Choose encrypted backup</button>
        </form>
      </section>
      {recovery && (
        <section className="card">
          <h2>Verified recovery copy</h2>
          <p>
            {recovery.length} authenticated records. Your active vault has not
            been changed.
          </p>
          <fieldset disabled={readOnly}>
            <legend>
              {readOnly ? "Verified records" : "Select records to import"}
            </legend>
            {recovery.map((row) => (
              <label className="check" key={row.id}>
                <input
                  type="checkbox"
                  checked={ids.includes(row.id)}
                  onChange={(e) =>
                    setIds(
                      e.target.checked
                        ? [...ids, row.id]
                        : ids.filter((id) => id !== row.id),
                    )
                  }
                />
                {row.title} <small>{row.login}</small>
              </label>
            ))}
          </fieldset>
          <div className="actions">
            {!exists && (
              <button
                className="primary"
                disabled={busy}
                onClick={() => void perform(onActivate)}
              >
                Use recovered vault on this device
              </button>
            )}
            <button
              disabled={busy}
              onClick={() =>
                void perform(async () => {
                  await run({ kind: "recovery_create" });
                  notify(
                    "Separate recovered vault created. Existing data is unchanged.",
                  );
                })
              }
            >
              Create separate recovered vault
            </button>
            {unlocked && !readOnly && (
              <button
                disabled={busy || !ids.length}
                onClick={() =>
                  void perform(async () => {
                    await run({ kind: "recovery_import", ids });
                    await onRefresh();
                    notify("Selected records imported as new records.");
                  })
                }
              >
                Import selected records
              </button>
            )}
            <button
              disabled={busy}
              onClick={() =>
                void perform(async () => {
                  await run({ kind: "close_recovery" });
                  setRecovery(null);
                  setIds([]);
                })
              }
            >
              Close recovery copy
            </button>
          </div>
          <p className="muted">
            A separate copy never overwrites your active vault. On a clean
            installation, “Use recovered vault on this device” creates the
            active vault without overwriting any existing file.
          </p>
        </section>
      )}
    </section>
  );
}
