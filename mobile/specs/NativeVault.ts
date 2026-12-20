import { TurboModuleRegistry } from 'react-native';
import type { TurboModule } from 'react-native';

export interface Spec extends TurboModule {
  status(): Promise<string>;
  create(password: string, confirmation: string): Promise<string>;
  unlock(password: string): Promise<string>;
  beginRejoin(): Promise<string>;
  pairingStatus(): Promise<string>;
  scanPairingInvitation(): Promise<string>;
  approvePairing(code: string): Promise<boolean>;
  checkPairingConnection(): Promise<boolean>;
  downloadFirstVault(): Promise<string>;
  installFirstVault(password: string): Promise<string>;
  cancelFirstTransfer(): Promise<boolean>;
  cancelPairing(): void;
  discardPendingPairing(): Promise<boolean>;
  syncStatus(): Promise<string>;
  syncNow(): Promise<string>;
  retryRemovalEvidence(): Promise<string>;
  removalNotice(): Promise<boolean>;
  acknowledgeRemovalNotice(): Promise<boolean>;
  syncConflict(id: string): Promise<string>;
  resolveConflict(id: string, heads: string, selected: string): Promise<string>;
  lock(): Promise<string>;
  exportBackup(): Promise<string>;
  chooseBackup(): Promise<string>;
  clearBackupSelection(): void;
  restoreBackup(password: string): Promise<string>;
  hasRecoveryArchive(): Promise<boolean>;
  listRecoveryArchives(): Promise<string>;
  openRecoveryArchive(id: string, password: string): Promise<string>;
  listRecoveryRecords(): Promise<string>;
  readRecoveryRecord(id: string): Promise<string>;
  importRecoveryRecords(selections: string): Promise<string>;
  closeRecoveryArchive(): void;
  listRecords(query: string): Promise<string>;
  readRecord(id: string): Promise<string>;
  saveRecord(id: string, fields: string): Promise<string>;
  deleteRecord(id: string): Promise<string>;
  copyCredential(id: string, password: boolean): Promise<string>;
}

export default TurboModuleRegistry.getEnforcing<Spec>('NativeVault');
