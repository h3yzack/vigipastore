import { TurboModuleRegistry } from 'react-native';
import type { TurboModule } from 'react-native';

export interface Spec extends TurboModule {
  status(): Promise<string>;
  create(password: string, confirmation: string): Promise<string>;
  unlock(password: string): Promise<string>;
  lock(): Promise<string>;
  exportBackup(): Promise<string>;
  chooseBackup(): Promise<string>;
  clearBackupSelection(): void;
  restoreBackup(password: string): Promise<string>;
  listRecords(query: string): Promise<string>;
  readRecord(id: string): Promise<string>;
  saveRecord(id: string, fields: string): Promise<string>;
  deleteRecord(id: string): Promise<string>;
  copyCredential(id: string, password: boolean): Promise<string>;
}

export default TurboModuleRegistry.getEnforcing<Spec>('NativeVault');
