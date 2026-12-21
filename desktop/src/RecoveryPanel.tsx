import { useState, type Ref } from "react";
import BackupReminderSettings from "./BackupReminderSettings";
import { VaultNameForm } from "./VaultAccessForm";
import LocalDateTime from "./LocalDateTime";
import type { BackupReminder, Summary, Work } from "./types";
export default function Backup({
  unlocked,
  embedded = false,
  readOnly = false,
  trackingMessage,
  vaultName = "My vault",
  restoreAsNew,
  lastBackupExport,
  backupReminder,
  backupReminderDue,
  backupReminderUnavailable,
  exportButton,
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
  vaultName?: string;
  restoreAsNew?: (name: string, password: string, confirmation: string) => void;
  lastBackupExport?: number | null;
  backupReminder?: BackupReminder | null;
  backupReminderDue: boolean;
  backupReminderUnavailable?: boolean;
  exportButton?: Ref<HTMLButtonElement>;
  exists: boolean;
  onActivate: () => Promise<void>;
  onBack?: () => void;
  onRefresh: () => Promise<void>;
}) {
  const [password, setPassword] = useState(""),
    [recovery, setRecovery] = useState<Summary[] | null>(null),
    [ids, setIds] = useState<string[]>([]),
    [replace, setReplace] = useState(false),
    [showNewVault, setShowNewVault] = useState(false);
  if (showNewVault && restoreAsNew) {
    return (
      <VaultNameForm
        restore
        busy={busy}
        save={restoreAsNew}
        cancel={() => setShowNewVault(false)}
      />
    );
  }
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
          <div className="backup-export-date">
            <strong>Last successful export</strong>
            {lastBackupExport == null ? (
              <span>No successful export recorded.</span>
            ) : (
              <LocalDateTime value={lastBackupExport} />
            )}
          </div>
          <label className="check">
            <input
              type="checkbox"
              checked={replace}
              onChange={(e) => setReplace(e.target.checked)}
            />
            Allow replacing an existing encrypted backup
          </label>
          <button
            ref={exportButton}
            disabled={busy}
            onClick={() =>
              void perform(async () => {
                const outcome = await run({ kind: "export", replace });
                switch (outcome) {
                  case "recorded":
                    notify("Encrypted backup exported.");
                    break;
                  case "unrecorded":
                    notify(
                      "Backup saved. Last export time couldn’t be recorded.",
                    );
                    break;
                  case "unconfirmed":
                    notify(
                      "Backup file was written, but saving could not be confirmed.",
                    );
                    break;
                  default:
                    throw "BackupExportUnavailable";
                }
              })
            }
          >
            Choose backup destination
          </button>
        </section>
      )}
      {unlocked && embedded && (
        <BackupReminderSettings
          key={backupReminder?.days ?? 0}
          reminder={backupReminder}
          due={backupReminderDue}
          unavailable={backupReminderUnavailable}
          busy={busy}
          save={(days) =>
            void perform(async () => {
              await run({ kind: "set_backup_reminder", days });
            })
          }
        />
      )}
      {exists && !unlocked ? (
        <p>
          Unlock your vault to import records from an encrypted backup in
          Settings → Backup &amp; restore.
        </p>
      ) : readOnly && !restoreAsNew ? (
        <p>Import is unavailable while vault editing is paused.</p>
      ) : recovery === null ? (
        <section className="card">
          <h2>Open recovery copy</h2>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              const pw = password;
              setPassword("");
              void perform(async () => {
                try {
                  await run({ kind: "recover", password: pw });
                } catch (error) {
                  if (error === "UnlockFailed" || error === "IntegrityFailed") {
                    throw "BackupVerificationFailed";
                  }
                  if (error === "InvalidFormat" || error === "Io") {
                    throw "BackupUnreadable";
                  }
                  throw error;
                }
                setRecovery(
                  (await run({ kind: "recovery_list" })) as Summary[],
                );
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
            <button className="primary" disabled={busy}>
              Choose encrypted backup
            </button>
          </form>
        </section>
      ) : (
        <section className="card">
          <h2>Verified recovery copy</h2>
          <p>
            {recovery.length} {recovery.length === 1 ? "record" : "records"}{" "}
            available in this backup.
          </p>
          {exists ? (
            <>
              {!readOnly && (
                <>
                  <h3>Import into {vaultName}</h3>
                  <p>
                    Selected records are added as new entries. Existing records
                    stay intact.
                  </p>
                  {recovery.length > 0 && (
                    <fieldset disabled={busy}>
                      <legend>Select records to import</legend>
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
                  )}
                  <button
                    className="primary"
                    disabled={busy || !ids.length}
                    onClick={() =>
                      void perform(async () => {
                        await run({ kind: "recovery_import", ids });
                        setIds([]);
                        await onRefresh();
                        notify("Selected records imported as new entries.");
                      })
                    }
                  >
                    Import selected records
                  </button>
                </>
              )}
              {restoreAsNew && (
                <section className="recovery-review-footer">
                  <h3>Restore as a new vault</h3>
                  <p>
                    Restore all records into a new vault with its own master
                    password.
                  </p>
                  <button
                    className="primary"
                    disabled={busy}
                    onClick={() => setShowNewVault(true)}
                  >
                    Restore as a new vault
                  </button>
                </section>
              )}
            </>
          ) : (
            <>
              <h3>Use this backup as My vault</h3>
              <p>
                Create the active vault on this device. You’ll unlock it with
                the backup’s master password.
              </p>
              {recovery.length > 0 && (
                <ul>
                  {recovery.map((row) => (
                    <li key={row.id}>
                      {row.title} <small>{row.login}</small>
                    </li>
                  ))}
                </ul>
              )}
              <button
                className="primary"
                disabled={busy}
                onClick={() => void perform(onActivate)}
              >
                Restore as My vault
              </button>
            </>
          )}
          <div className="recovery-review-footer">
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
        </section>
      )}
    </section>
  );
}
