import Shield from "./Shield";
import DeleteDialog from "./DeleteDialog";
import Settings, { type SettingsSection } from "./SettingsPanel";
import MasterPasswordForm from "./MasterPasswordForm";
import Backup from "./RecoveryPanel";
import Generator from "./GeneratorPanel";
import Details from "./RecordDetails";
import Unlock from "./UnlockForm";
import { useCallback, useEffect, useRef, useState } from "react";
import {
  request,
  onLocked,
  onVaultPrepared,
  onVaultSynced,
  activity,
} from "./api";
import type { Operation, Status, Summary, VaultRecord } from "./types";
import RecordForm, { emptyRecord } from "./RecordForm";
const messages: Record<string, string> = {
  UnsupportedFormat:
    "This vault or backup uses an unsupported format. Use a file created with this version.",
  ClockUnavailable:
    "Your device clock is unavailable or outside the supported range. Check its date and time, then try again.",
  UnlockFailed: "Unable to unlock. Check the master password and vault file.",
  IntegrityFailed: "Integrity verification failed. The file may be damaged.",
  BackupVerificationFailed:
    "Couldn’t open this backup. Check the backup password or choose another file.",
  BackupUnreadable:
    "Couldn’t read this backup. Check the file is accessible or choose another encrypted backup.",
  BackupExportUnavailable:
    "Couldn’t confirm the export. Check the backup destination.",
  Locked: "The vault is locked. Please unlock it again.",
  CreationGated: "Vault creation is unavailable in this build.",
  AlreadyExists: "That destination already exists. Choose an unused file.",
  ConfirmationMismatch: "The master passwords do not match.",
  CurrentPasswordIncorrect: "The current master password is incorrect.",
  PasswordUnchanged: "Choose a different new master password.",
  InvalidMasterPassword: "Enter a valid master password.",
  PasswordChangeUnavailable:
    "Master password changes are available for standalone vaults only.",
  SecureStorageUnavailable:
    "Secure storage is unavailable. Try again after unlocking it.",
  Cancelled: "Operation cancelled.",
  ResourceLimit:
    "This operation exceeds the supported resource or time limits.",
  InvalidConfiguration: "Check the length, character classes or timeout.",
  UnresolvedConflicts:
    "Resolve vault conflicts in Settings → Devices before exporting a backup.",
  ClipboardUnavailable: "The clipboard is unavailable.",
  NotFound: "The selected record or recovery copy is no longer available.",
  TrackingUnavailable:
    "Editing is paused. Open All records for the steps to restore editing.",
};
const trackingMessages: Record<NonNullable<Status["trackingIssue"]>, string> = {
  StorageUnavailable:
    "Editing is paused because VigiPastore cannot access its protected checkpoint. Unlock your macOS Keychain, then lock and reopen this vault.",
  RecoveryRequired:
    "Editing is paused because VigiPastore could not verify the protected device identity or vault history. Open the vault on a device with its original paired identity to recover editing and backups.",
  UnsupportedPlatform:
    "This device can read the paired vault. To edit it, open it on the Mac that prepared it.",
};
export default function App() {
  const [status, setStatus] = useState<Status | null>(null),
    [page, setPage] = useState("records"),
    [settingsSection, setSettingsSection] =
      useState<SettingsSection>("general"),
    [rows, setRows] = useState<Summary[]>([]),
    [query, setQuery] = useState(""),
    [selected, setSelected] = useState<VaultRecord | null>(null),
    [editing, setEditing] = useState(false),
    [deleting, setDeleting] = useState(false),
    [busy, setBusy] = useState(false),
    [error, setError] = useState(""),
    [notice, setNotice] = useState(""),
    [syncRevision, setSyncRevision] = useState(0);
  const revision = useRef(0),
    selection = useRef(""),
    searchRevision = useRef(0);
  const reset = useCallback(() => {
    revision.current++;
    selection.current = "";
    setRows([]);
    setSelected(null);
    setQuery("");
    setEditing(false);
    setDeleting(false);
    setBusy(false);
    setError("");
    setNotice("");
    setPage("records");
    setSettingsSection("general");
    setStatus((s) => (s ? { ...s, locked: true } : s));
  }, []);
  const run = useCallback(async (operation: Operation) => {
    const version = revision.current;
    const value = await request(operation);
    if (
      version === revision.current &&
      ["save", "delete", "recovery_import", "export"].includes(operation.kind)
    ) {
      const next = (await request({ kind: "status" }).catch(
        () => null,
      )) as Status | null;
      if (version === revision.current && next) setStatus(next);
    }
    if (version !== revision.current) throw "Cancelled";
    return value;
  }, []);
  const refreshStatus = useCallback(async () => {
    const s = (await run({ kind: "status" })) as Status;
    setStatus(s);
  }, [run]);
  const report = useCallback(
    (e: unknown) => {
      if (e === "Locked") {
        reset();
        void refreshStatus();
      } else
        setError(
          messages[String(e)] ??
            "The operation could not be completed. No sensitive details are logged.",
        );
    },
    [refreshStatus, reset],
  );
  const perform = async (action: () => Promise<void>) => {
    const version = revision.current;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await action();
    } catch (e) {
      if (version === revision.current) report(e);
    } finally {
      if (version === revision.current) setBusy(false);
    }
  };
  useEffect(() => {
    let mounted = true;
    const cleanup: (() => void)[] = [];
    const subscribe = (listener: Promise<() => void>) =>
      void listener
        .then((unlisten) => {
          if (mounted) cleanup.push(unlisten);
          else unlisten();
        })
        .catch(() => {});
    subscribe(
      onLocked(() => {
        if (mounted) {
          reset();
          void refreshStatus().catch(() => {});
        }
      }),
    );
    subscribe(
      onVaultPrepared(() => {
        if (mounted) {
          setEditing(false);
          setDeleting(false);
          void refreshStatus().catch(report);
        }
      }),
    );
    subscribe(
      onVaultSynced(() => {
        if (mounted) setSyncRevision((n) => n + 1);
      }),
    );
    void refreshStatus().catch((e) => {
      if (mounted) report(e);
    });
    return () => {
      mounted = false;
      for (const unlisten of cleanup) unlisten();
    };
  }, [refreshStatus, report, reset]);
  useEffect(() => {
    let last = 0;
    const touch = (e: Event) => {
      if (e.isTrusted && Date.now() - last > 1000) {
        last = Date.now();
        activity();
      }
    };
    for (const name of ["pointerdown", "keydown", "wheel"])
      window.addEventListener(name, touch, { passive: true });
    return () => {
      for (const name of ["pointerdown", "keydown", "wheel"])
        window.removeEventListener(name, touch);
    };
  }, []);
  const reload = useCallback(async () => {
    const n = ++searchRevision.current;
    const data = (await run({ kind: "list", query })) as Summary[];
    if (n === searchRevision.current) setRows(data);
  }, [query, run]);
  useEffect(() => {
    if (status && !status.locked && page === "records")
      void reload().catch((e) => {
        if (e !== "Cancelled") report(e);
      });
  }, [status?.locked, page, reload, report, syncRevision]);
  const choose = (row: Summary) => {
    selection.current = row.id;
    setSelected(null);
    setEditing(false);
    void perform(async () => {
      const record = (await run({ kind: "read", id: row.id })) as VaultRecord;
      if (selection.current === row.id) setSelected(record);
    });
  };
  const navigate = (next: string, section: SettingsSection = "general") => {
    selection.current = "";
    setPage(next);
    setSettingsSection(section);
    setSelected(null);
    setEditing(false);
    setDeleting(false);
    setError("");
    setNotice("");
    if (next === "settings" && section === "general")
      void refreshStatus().catch(report);
  };
  if (!status)
    return (
      <main className="loading">
        <h1>VigiPastore</h1>
        <p role="status">Opening local vault…</p>
        {error && <p role="alert">{error}</p>}
      </main>
    );
  const backup = (
    <Backup
      readOnly={status.readOnly}
      lastBackupExport={status.lastBackupExport}
      trackingMessage={
        status.trackingIssue
          ? trackingMessages[status.trackingIssue]
          : undefined
      }
      key={revision.current}
      unlocked={!status.locked}
      embedded={!status.locked}
      exists={status.exists}
      onBack={status.locked ? () => navigate("records") : undefined}
      onActivate={async () => {
        await run({ kind: "recovery_activate" });
        await refreshStatus();
        navigate("records");
      }}
      busy={busy}
      run={run}
      perform={perform}
      notify={setNotice}
      onRefresh={reload}
    />
  );
  return (
    <div className="shell">
      <div className="experimental">
        △ Experimental build — use test credentials only
      </div>
      <aside>
        <div className="brand">
          <Shield /> VigiPastore
        </div>
        <div className="eyebrow">PERSONAL VAULT</div>
        <p className="vault-name">▣ &nbsp; My vault</p>
        {!status.locked && (
          <nav aria-label="Main navigation">
            {[
              ["records", "All records"],
              ["generator", "Password generator"],
              ["settings", "Settings"],
            ].map(([key, label]) => (
              <button
                key={key}
                aria-current={page === key ? "page" : undefined}
                onClick={() => navigate(key)}
                disabled={busy || (status.locked && key === "generator")}
              >
                {label}
                {key === "records" && !status.locked && (
                  <span>{rows.length}</span>
                )}
              </button>
            ))}
          </nav>
        )}
        <div className="sidebar-bottom">
          <p>● Stored on this device</p>
          {!status.locked && (
            <button
              onClick={() => {
                reset();
                void request({ kind: "lock" })
                  .then(refreshStatus)
                  .catch(report);
              }}
            >
              Lock vault
            </button>
          )}
        </div>
      </aside>
      <main
        className={
          page === "records" && !status.locked
            ? "vault-content"
            : status.locked && page === "backup"
              ? "page-content locked-restore-content"
              : "page-content"
        }
      >
        {error && (
          <div className="feedback error" role="alert">
            {error}
          </div>
        )}
        {notice && (
          <div className="feedback" role="status">
            {notice}
          </div>
        )}
        {status.locked && page !== "backup" ? (
          <Unlock
            key={revision.current}
            status={status}
            busy={busy}
            onSubmit={(password, confirmation) =>
              void perform(async () => {
                await run(
                  status.exists
                    ? { kind: "unlock", password }
                    : { kind: "create", password, confirmation },
                );
                await refreshStatus();
              })
            }
            onRecover={() => navigate("backup")}
          />
        ) : page === "records" ? (
          <>
            <section className="record-list">
              <header>
                <h1>All records</h1>
                {!status.readOnly && (
                  <button
                    className="primary"
                    disabled={busy}
                    onClick={() => {
                      selection.current = "";
                      setSelected(null);
                      setEditing(true);
                    }}
                  >
                    + New record
                  </button>
                )}
              </header>
              {status.trackingIssue ? (
                <div role="status">
                  <p>{trackingMessages[status.trackingIssue]}</p>
                  {status.trackingIssue === "RecoveryRequired" && (
                    <button
                      className="secondary"
                      onClick={() => navigate("settings", "backup")}
                    >
                      Open Backup &amp; Restore
                    </button>
                  )}
                </div>
              ) : (
                status.readOnly && (
                  <p className="muted">This prepared vault is read-only.</p>
                )
              )}
              <label className="search">
                <span className="sr-only">Search records</span>
                <input
                  placeholder="Search records"
                  value={query}
                  maxLength={1024}
                  onChange={(e) => setQuery(e.target.value)}
                />
              </label>
              <p className="muted">{rows.length} records</p>
              <div aria-label="Records">
                {rows.map((row) => (
                  <button
                    key={row.id}
                    disabled={busy}
                    className={
                      "record-row " + (selected?.id === row.id ? "active" : "")
                    }
                    onClick={() => choose(row)}
                  >
                    <span className="avatar">
                      {row.title.slice(0, 1).toUpperCase()}
                    </span>
                    <span>
                      <strong>{row.title}</strong>
                      <small>{row.login}</small>
                    </span>
                  </button>
                ))}
                {!rows.length && (
                  <p className="empty">
                    {query
                      ? "No matching records."
                      : status.readOnly
                        ? "Your vault is empty."
                        : "Your vault is empty. Add your first record."}
                  </p>
                )}
              </div>
            </section>
            <section className="details">
              {editing ? (
                <RecordForm
                  key={selected?.id ?? "new"}
                  initial={selected ?? emptyRecord}
                  busy={busy}
                  onCancel={() => setEditing(false)}
                  onSave={(record) =>
                    void perform(async () => {
                      const id = (await run({
                        kind: "save",
                        id: selected?.id ?? null,
                        record,
                      })) as string;
                      setEditing(false);
                      await reload();
                      setSelected(
                        (await run({ kind: "read", id })) as VaultRecord,
                      );
                      setNotice("Record saved.");
                    })
                  }
                />
              ) : selected ? (
                <>
                  <header>
                    <div className="record-heading">
                      <span className="avatar large">
                        {selected.title.slice(0, 1)}
                      </span>
                      <div>
                        <h1>{selected.title}</h1>
                        <p className="muted">Login record</p>
                      </div>
                    </div>
                    {!status.readOnly && (
                      <div className="actions">
                        <button
                          disabled={busy}
                          onClick={() => setEditing(true)}
                        >
                          Edit
                        </button>
                        <button
                          className="danger"
                          disabled={busy}
                          onClick={() => setDeleting(true)}
                        >
                          Delete
                        </button>
                      </div>
                    )}
                  </header>
                  <Details
                    key={selected.id}
                    record={selected}
                    copy={(field) =>
                      void perform(async () => {
                        await run({ kind: "copy", id: selected.id, field });
                        setNotice(
                          "Copied. Clears after 30 seconds if unchanged.",
                        );
                      })
                    }
                  />
                  <button
                    className="link"
                    onClick={() => navigate("generator")}
                  >
                    Generate a password
                  </button>
                </>
              ) : (
                <div className="empty">
                  <h2>Your local vault</h2>
                  <p>Select a record to view it, or create a new one.</p>
                </div>
              )}
            </section>
          </>
        ) : page === "generator" ? (
          <Generator
            key={revision.current}
            busy={busy}
            run={run}
            perform={perform}
            notify={setNotice}
          />
        ) : page === "backup" ? (
          backup
        ) : (
          <Settings
            status={status}
            busy={busy}
            section={settingsSection}
            select={(section) => navigate("settings", section)}
            passwordChange={
              status.passwordChangeAvailable && (
                <MasterPasswordForm
                  busy={busy}
                  change={({ currentPassword, newPassword, confirmation }) =>
                    void perform(async () => {
                      if (newPassword !== confirmation)
                        throw "ConfirmationMismatch";
                      await request({
                        kind: "change_master_password",
                        currentPassword,
                        newPassword,
                        confirmation,
                      });
                      reset();
                      setNotice(
                        "Master password changed. Unlock with your new password.",
                      );
                      await refreshStatus();
                    })
                  }
                />
              )
            }
            backup={backup}
            save={(seconds) =>
              void perform(async () => {
                await run({ kind: "configure", seconds });
                await refreshStatus();
                setNotice("Inactivity timeout updated for this session.");
              })
            }
          />
        )}
      </main>
      <footer>
        <span>{status.locked ? "♧ Vault locked" : "♧ Vault unlocked"}</span>
        <span>Auto-lock after {status.timeout / 60} minutes of inactivity</span>
      </footer>
      {deleting && selected && (
        <DeleteDialog
          title={selected.title}
          busy={busy}
          cancel={() => setDeleting(false)}
          confirm={() =>
            void perform(async () => {
              await run({ kind: "delete", id: selected.id });
              setSelected(null);
              setDeleting(false);
              await reload();
              setNotice("Record deleted.");
            })
          }
        />
      )}
    </div>
  );
}
