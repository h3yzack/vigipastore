import { TurboModuleRegistry } from 'react-native';
import type { TurboModule } from 'react-native';

export interface Spec extends TurboModule {
  status(): Promise<string>;
  create(password: string, confirmation: string): Promise<string>;
  unlock(password: string): Promise<string>;
  lock(): Promise<string>;
}

export default TurboModuleRegistry.getEnforcing<Spec>('NativeVault');
