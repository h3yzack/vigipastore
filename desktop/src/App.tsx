import Shield from "./Shield";
import DeleteDialog from "./DeleteDialog";
import Settings, { type SettingsSection } from "./SettingsPanel";
import MasterPasswordForm from "./MasterPasswordForm";
import Backup from "./RecoveryPanel";
import { useBackupReminderDue } from "./BackupReminderSettings";
import CsvImportPanel from "./CsvImportPanel";
import Generator from "./GeneratorPanel";
import PasswordHealthPanel from "./PasswordHealthPanel";
import Details from "./RecordDetails";
import RecordIconButton from "./RecordIconButton";
import RecordQuickAccess from "./RecordQuickAccess";
import Unlock from "./UnlockForm";
import TouchIdPanel from "./TouchIdPanel";
import VaultSwitcher from "./VaultSwitcher";
import { VaultNameForm, VaultPasswordPrompt } from "./VaultAccessForm";
import { useCallback, useEffect, useRef, useState } from "react";
import {
  request,
  touchIdRequest,
  touchIdStatus,
  onLocked,
  onVaultPrepared,
  onVaultSynced,
  activity,
} from "./api";
import type {
  Operation,
  Status,
  TouchIdStatus,
  Summary,
  VaultOption,
  VaultRecord,
} from "./types";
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
  BackupReminderUnavailable: "Couldn’t save backup reminders for this vault.",
  BackupExportUnavailable:
    "Couldn’t confirm the export. Check the backup destination.",
  Locked: "The vault is locked. Please unlock it again.",
  TouchIdUnavailable:
    "Touch ID is unavailable. Enter your master password to unlock.",
  TouchIdCancelled: "Touch ID cancelled. You can use your master password.",
  TouchIdFailed:
    "Touch ID couldn’t verify you. You can use your master password.",
  TouchIdEnrollmentInvalid:
    "Set up Touch ID again after unlocking with your master password.",
  TouchIdAlreadyEnabled: "Touch ID is already enabled for this vault.",
  CsvReviewExpired:
    "This import review expired. Cancel and choose the CSV file again.",
  InvalidCsvSelection:
    "The selected rows could not be imported. Review your selection.",
  CsvSyncUnavailable:
    "This vault has been set up for Wi-Fi sync. To import a CSV, switch to a vault that has never been set up for sync.",
  CsvImportUnavailable:
    "CSV import is unavailable for this vault. Check its protected storage and try again.",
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
  VaultFileMissing:
    "This vault file could not be found. Locate it or choose another vault.",
  VaultFileUnavailable:
    "This vault file is unavailable. Choose another VigiPastore vault file.",
  VaultUnsupportedFile:
    "This file is not a supported VigiPastore vault. Choose another vault file.",
  VaultCatalogUnavailable:
    "VigiPastore could not update the vault list. Your existing vault files are preserved.",
  VaultIdentityMismatch:
    "This file belongs to a different vault. Choose the original vault file.",
  VaultIdentityUnknown:
    "This vault’s identity has not been verified. Open the file as an existing vault.",
  DuplicateVault: "This vault is already listed. Select it from the sidebar.",
  InvalidVaultName: "Enter a vault name of up to 64 characters.",
  ResourceLimit:
    "This operation exceeds the supported resource or time limits.",
  InvalidConfiguration: "Check the generator or auto-lock settings.",
  UnresolvedConflicts:
    "Resolve vault conflicts in Settings → Devices before exporting a backup.",
  FavoritesUnavailable: "Couldn’t save favorites for this vault.",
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
    [loadedQuery, setLoadedQuery] = useState<string | null>(null),
    [favoritesOnly, setFavoritesOnly] = useState(false),
    [tagOptions, setTagOptions] = useState<string[]>([]),
    [activeTag, setActiveTag] = useState(""),
    [tagRevision, setTagRevision] = useState(0),
    [selected, setSelected] = useState<VaultRecord | null>(null),
    [editing, setEditing] = useState(false),
    [deleting, setDeleting] = useState(false),
    [busy, setBusy] = useState(false),
    [error, setError] = useState(""),
    [notice, setNotice] = useState(""),
    [syncRevision, setSyncRevision] = useState(0),
    [vaultPrompt, setVaultPrompt] = useState<VaultOption | null>(null),
    [creatingVault, setCreatingVault] = useState(false),
    [openSwitcher, setOpenSwitcher] = useState(0),
    [touchId, setTouchId] = useState<{
      target: string | undefined;
      status: TouchIdStatus;
    }>(),
    [touchIdRevision, setTouchIdRevision] = useState(0);
  const touchTarget = vaultPrompt?.id ?? status?.vaultId;
  const currentTouchId =
    status?.touchIdEnabledInBuild && touchId?.target === touchTarget
      ? touchId?.status
      : undefined;
  const updateTouchId = () => setTouchIdRevision((value) => value + 1);
  useEffect(() => {
    if (!status?.touchIdEnabledInBuild) return;
    let current = true;
    void touchIdStatus(touchTarget)
      .then((value) => {
        if (current) setTouchId({ target: touchTarget, status: value });
      })
      .catch(() => {
        if (current)
          setTouchId({
            target: touchTarget,
            status: { supported: false, available: false, enabled: false },
          });
      });
    return () => {
      current = false;
    };
  }, [
    status?.touchIdEnabledInBuild,
    status?.locked,
    status?.epoch,
    touchTarget,
    touchIdRevision,
  ]);
  const revision = useRef(0),
    selection = useRef(""),
    searchRevision = useRef(0),
    switchPromptVisible = useRef(false),
    detailsHeading = useRef<HTMLHeadingElement>(null),
    focusRecord = useRef(""),
    favoriteFilter = useRef<HTMLButtonElement>(null),
    focusFavoriteFilter = useRef(false),
    exportButton = useRef<HTMLButtonElement>(null),
    focusBackupExport = useRef(false);
  const backupReminderDue = useBackupReminderDue(
    !status || status.locked || vaultPrompt || creatingVault
      ? null
      : (status.backupReminder?.dueAt ?? null),
  );
  const reset = useCallback(() => {
    revision.current++;
    selection.current = "";
    setRows([]);
    setSelected(null);
    setQuery("");
    setLoadedQuery(null);
    setFavoritesOnly(false);
    setTagOptions([]);
    setActiveTag("");
    focusRecord.current = "";
    focusFavoriteFilter.current = false;
    focusBackupExport.current = false;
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
      [
        "save",
        "delete",
        "recovery_import",
        "export",
        "set_backup_reminder",
      ].includes(operation.kind)
    ) {
      const next = (await request({ kind: "status" }).catch(
        () => null,
      )) as Status | null;
      if (version === revision.current && next) setStatus(next);
    }
    if (version !== revision.current) throw "Cancelled";
    if (
      ["save", "delete", "recovery_import", "csv_commit"].includes(
        operation.kind,
      )
    )
      setTagRevision((value) => value + 1);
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
        if (mounted && !switchPromptVisible.current) {
          setEditing(false);
          setDeleting(false);
          void refreshStatus().catch(report);
        }
      }),
    );
    subscribe(
      onVaultSynced(() => {
        if (mounted && !switchPromptVisible.current)
          setSyncRevision((n) => n + 1);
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
      if (
        e.isTrusted &&
        !switchPromptVisible.current &&
        Date.now() - last > 1000
      ) {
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
    if (n === searchRevision.current) {
      setRows(data);
      setLoadedQuery(query);
    }
  }, [query, run]);
  useEffect(() => {
    if (
      status &&
      !status.locked &&
      !vaultPrompt &&
      !creatingVault &&
      page === "records"
    )
      void reload().catch((e) => {
        if (e !== "Cancelled") report(e);
      });
  }, [
    status?.locked,
    status?.vaultId,
    page,
    reload,
    report,
    syncRevision,
    vaultPrompt,
    creatingVault,
  ]);
  useEffect(() => {
    if (
      status?.locked !== false ||
      vaultPrompt ||
      creatingVault ||
      page !== "records"
    )
      return;
    let current = true;
    void run({ kind: "list_tags" })
      .then((value) => {
        if (!current) return;
        const next = (value as string[] | null) ?? [];
        setTagOptions(next);
        setActiveTag((tag) => (next.includes(tag) ? tag : ""));
      })
      .catch((error) => {
        if (current && error !== "Cancelled") report(error);
      });
    return () => {
      current = false;
    };
  }, [
    status?.locked,
    status?.vaultId,
    status?.epoch,
    vaultPrompt,
    creatingVault,
    page,
    run,
    report,
    tagRevision,
    syncRevision,
  ]);
  useEffect(() => {
    if (selected && focusRecord.current === selected.id) {
      detailsHeading.current?.focus();
      focusRecord.current = "";
    }
    if (!busy && focusFavoriteFilter.current) {
      favoriteFilter.current?.focus();
      focusFavoriteFilter.current = false;
    }
  }, [busy, selected]);
  useEffect(() => {
    if (
      page === "settings" &&
      settingsSection === "backup" &&
      focusBackupExport.current
    ) {
      exportButton.current?.focus();
      focusBackupExport.current = false;
    }
  }, [page, settingsSection]);
  const choose = (row: Pick<Summary, "id">, fromKeyboard: boolean) => {
    focusRecord.current = fromKeyboard ? row.id : "";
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
    focusRecord.current = "";
    if (next === "records") setFavoritesOnly(false);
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
  const vaultName = status.vaultName ?? "My vault";
  const currentMissing = status.vaults?.some(
    (vault) => vault.id === status.vaultId && vault.missing,
  );
  const exitPrompt = () => {
    switchPromptVisible.current = false;
    setVaultPrompt(null);
    setError("");
  };
  const beginPrompt = (vault: VaultOption) => {
    if (!status.locked && vault.id === status.vaultId) {
      exitPrompt();
      return;
    }
    revision.current++;
    switchPromptVisible.current = true;
    selection.current = "";
    setSelected(null);
    setRows([]);
    setLoadedQuery(null);
    setTagOptions([]);
    setActiveTag("");
    focusRecord.current = "";
    setEditing(false);
    setDeleting(false);
    setError("");
    setNotice("");
    setCreatingVault(false);
    setVaultPrompt(vault);
  };
  const pickVault = (id?: string) =>
    void perform(async () => {
      let vault: VaultOption;
      try {
        vault = (await run({
          kind: "pick_vault",
          id: id ?? null,
        })) as VaultOption;
      } catch (error) {
        if (error === "Cancelled") return;
        throw error;
      }
      // perform cannot clear busy after beginPrompt invalidates the prior revision.
      setBusy(false);
      beginPrompt(vault);
    });
  const handoff = async (operation: Operation | (() => Promise<unknown>)) => {
    reset();
    const version = revision.current;
    setBusy(true);
    try {
      if (typeof operation === "function") await operation();
      else await request(operation);
      if (version !== revision.current) return;
      await refreshStatus();
      if (version !== revision.current) return;
      exitPrompt();
      setCreatingVault(false);
    } catch (error) {
      if (version !== revision.current) return;
      await refreshStatus().catch(() => {});
      if (version !== revision.current) return;
      report(error);
    } finally {
      if (version === revision.current) {
        setBusy(false);
        updateTouchId();
      }
    }
  };
  const createVault = (
    name: string,
    password: string,
    confirmation: string,
    restore: boolean,
  ) =>
    void handoff({
      kind: "create_vault",
      name,
      password,
      confirmation,
      restore,
    });

  const backup = (
    <Backup
      readOnly={status.readOnly}
      vaultName={vaultName}
      restoreAsNew={
        status.vaults && status.creationEnabled && !status.locked
          ? (name, password, confirmation) =>
              createVault(name, password, confirmation, true)
          : undefined
      }
      lastBackupExport={status.lastBackupExport}
      backupReminder={status.backupReminder}
      backupReminderDue={backupReminderDue}
      backupReminderUnavailable={status.backupReminderUnavailable}
      exportButton={exportButton}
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
      {(import.meta.env.DEV || import.meta.env.MODE !== "stable-release") && (
        <div className="experimental">
          △ Experimental build — use test credentials only
        </div>
      )}
      <aside>
        <div className="brand">
          <Shield /> VigiPastore
        </div>
        <div className="eyebrow">PERSONAL VAULT</div>
        {status.vaults ? (
          <VaultSwitcher
            name={vaultName}
            current={!status.locked ? status.vaultId : undefined}
            vaults={status.vaults}
            disabled={busy}
            creationEnabled={status.creationEnabled}
            openRequested={openSwitcher}
            choose={(vault) =>
              vault.missing ? pickVault(vault.id) : beginPrompt(vault)
            }
            create={() => {
              exitPrompt();
              setCreatingVault(true);
            }}
            open={() => pickVault()}
          />
        ) : (
          <p className="vault-name">▣ &nbsp; My vault</p>
        )}
        {!status.locked && !vaultPrompt && !creatingVault && (
          <nav aria-label="Main navigation">
            {[
              ["records", "All records"],
              ["generator", "Password generator"],
              ["password-health", "Password Health"],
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
          page === "records" && !status.locked && !vaultPrompt && !creatingVault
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
        {backupReminderDue &&
          !editing &&
          !deleting &&
          !(page === "settings" && settingsSection === "backup") && (
            <section className="backup-due-notice" aria-label="Backup reminder">
              <span role="status">
                <strong>Backup overdue.</strong> Export a new encrypted backup
                for this vault.
              </span>
              <button
                type="button"
                disabled={busy}
                onClick={() => {
                  focusBackupExport.current = true;
                  navigate("settings", "backup");
                }}
              >
                Go to backup export
              </button>
            </section>
          )}
        {creatingVault ? (
          <VaultNameForm
            key={revision.current}
            busy={busy}
            cancel={() => {
              setCreatingVault(false);
              setError("");
            }}
            save={(name, password, confirmation) =>
              createVault(name, password, confirmation, false)
            }
          />
        ) : vaultPrompt ? (
          <VaultPasswordPrompt
            key={`${revision.current}-${vaultPrompt.id}`}
            name={vaultPrompt.name}
            current={!status.locked ? vaultName : undefined}
            busy={busy}
            cancel={exitPrompt}
            chooseAnother={() => setOpenSwitcher((value) => value + 1)}
            touchUnlock={
              currentTouchId?.enabled
                ? () =>
                    void handoff(() =>
                      touchIdRequest({ kind: "unlock", id: vaultPrompt.id }),
                    )
                : undefined
            }
            unlock={(password) =>
              void handoff({
                kind: "switch_vault",
                id: vaultPrompt.id,
                password,
              })
            }
          />
        ) : status.locked && currentMissing && page !== "backup" ? (
          <section className="panel">
            <h1>Vault file could not be found</h1>
            <section className="card">
              <p>
                Locate {vaultName} or choose another vault from the sidebar.
              </p>
              <button
                className="primary"
                disabled={busy}
                onClick={() => pickVault(status.vaultId)}
              >
                Locate vault file
              </button>
            </section>
          </section>
        ) : status.locked && page !== "backup" ? (
          <Unlock
            key={revision.current}
            status={status}
            vaultName={vaultName}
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
            onTouchId={
              currentTouchId?.enabled
                ? () =>
                    void perform(async () => {
                      try {
                        await touchIdRequest({ kind: "unlock", id: null });
                      } catch (error) {
                        // A failed prompt can still retire the native session epoch.
                        await refreshStatus().catch(() => {});
                        throw error;
                      } finally {
                        updateTouchId();
                      }
                      await refreshStatus();
                    })
                : undefined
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
              <RecordQuickAccess
                rows={rows.filter(
                  (row) =>
                    (!favoritesOnly || row.favorite) &&
                    (!activeTag || row.tags?.includes(activeTag)),
                )}
                query={query}
                changeQuery={setQuery}
                ready={loadedQuery === query}
                favoritesOnly={favoritesOnly}
                favoritesButton={favoriteFilter}
                tagOptions={tagOptions}
                activeTag={activeTag}
                changeTag={setActiveTag}
                changeFilter={(favorites) => {
                  setFavoritesOnly(favorites);
                  if (favorites && !selected?.favorite) {
                    selection.current = "";
                    focusRecord.current = "";
                    setSelected(null);
                    setEditing(false);
                  }
                }}
                selected={selected?.id}
                isReadOnly={status.readOnly}
                busy={busy}
                shortcutsBlocked={editing || deleting}
                open={choose}
              />
            </section>
            <section className="details">
              {editing ? (
                <RecordForm
                  key={selected?.id ?? "new"}
                  initial={selected ?? emptyRecord}
                  tagOptions={tagOptions}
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
                        <h1 ref={detailsHeading} tabIndex={-1}>
                          {selected.title}
                        </h1>
                        <p className="muted">Login record</p>
                      </div>
                    </div>
                    <div className="actions details-actions">
                      <RecordIconButton
                        className="favorite-star"
                        icon={selected.favorite ? "favorite" : "unfavorite"}
                        label="Favorite record"
                        tooltip={
                          selected.favorite
                            ? "Remove from favorites"
                            : "Add to favorites"
                        }
                        aria-pressed={Boolean(selected.favorite)}
                        disabled={busy}
                        onClick={() =>
                          void perform(async () => {
                            const favorite = (await run({
                              kind: "set_favorite",
                              id: selected.id,
                              favorite: !selected.favorite,
                            })) as boolean;
                            setRows((current) =>
                              current.map((row) =>
                                row.id === selected.id
                                  ? { ...row, favorite }
                                  : row,
                              ),
                            );
                            if (favoritesOnly && !favorite) {
                              selection.current = "";
                              setSelected(null);
                              focusFavoriteFilter.current = true;
                            } else {
                              setSelected({ ...selected, favorite });
                            }
                            await reload();
                          })
                        }
                      />
                      {!status.readOnly && (
                        <>
                          <RecordIconButton
                            icon="edit"
                            label="Edit record"
                            disabled={busy}
                            onClick={() => setEditing(true)}
                          />
                          <RecordIconButton
                            className="danger"
                            icon="delete"
                            label="Delete record"
                            disabled={busy}
                            onClick={() => setDeleting(true)}
                          />
                        </>
                      )}
                    </div>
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
        ) : page === "password-health" ? (
          <PasswordHealthPanel
            key={`${status.vaultId}-${status.epoch}`}
            syncRevision={syncRevision}
            busy={busy}
            run={run}
            onLocked={report}
            open={(row) => {
              navigate("records");
              setQuery("");
              setActiveTag("");
              choose(row, true);
            }}
          />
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
            touchId={
              status.touchIdEnabledInBuild && (
                <TouchIdPanel
                  key={status.vaultId}
                  status={currentTouchId}
                  vaultName={vaultName}
                  busy={busy}
                  enable={(password) =>
                    void perform(async () => {
                      try {
                        await touchIdRequest({ kind: "enable", password });
                      } finally {
                        updateTouchId();
                      }
                    })
                  }
                  disable={() =>
                    void perform(async () => {
                      try {
                        await touchIdRequest({ kind: "disable" });
                      } finally {
                        updateTouchId();
                      }
                    })
                  }
                />
              )
            }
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
            csvImport={
              <CsvImportPanel
                key={revision.current}
                vaultName={vaultName}
                available={status.csvImportAvailable !== false}
                unavailableReason={status.csvImportError}
                busy={busy}
                run={run}
                perform={perform}
                onRefresh={reload}
              />
            }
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
