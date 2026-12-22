export interface VaultOption {
  id: string;
  name: string;
  missing?: boolean;
}

export interface BackupReminder {
  days: number;
  dueAt: number | null;
}

export interface TouchIdStatus {
  supported: boolean;
  available: boolean;
  enabled: boolean;
}

export interface Status {
  touchIdEnabledInBuild?: boolean;
  browserAutofillSupported?: boolean;
  vaults?: VaultOption[];
  vaultId?: string;
  vaultName?: string;
  readOnly?: boolean;
  passwordChangeAvailable?: boolean;
  csvImportAvailable?: boolean;
  csvImportError?: string | null;
  lastBackupExport?: number | null;
  backupReminder?: BackupReminder | null;
  backupReminderUnavailable?: boolean;
  trackingIssue?:
    "StorageUnavailable" | "RecoveryRequired" | "UnsupportedPlatform" | null;
  epoch: number;
  locked: boolean;
  exists: boolean;
  creationEnabled: boolean;
  timeout: number;
}
export interface Summary {
  id: string;
  title: string;
  login: string;
  tags?: string[];
  favorite?: boolean;
}
export type PasswordDate = { kind: "tracked_since" | "updated"; at: number };
export interface VaultRecord extends Summary {
  createdAt: number;
  modifiedAt: number;
  passwordDate?: PasswordDate | null;
  password: string;
  website: string;
  notes: string;
  tags: string[];
}
export type RecordInput = Omit<
  VaultRecord,
  "id" | "createdAt" | "modifiedAt" | "passwordDate" | "favorite"
>;

export interface Operation {
  kind: string;
  [key: string]: unknown;
}

export type Work = {
  busy: boolean;
  run: (op: Operation) => Promise<unknown>;
  perform: (action: () => Promise<void>) => Promise<void>;
  notify: (text: string) => void;
};
