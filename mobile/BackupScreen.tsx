import React, { useEffect, useState } from 'react';
import {
  AppState,
  BackHandler,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  View,
} from 'react-native';
import vault from './specs/NativeVault';
import RecordIcon, { VaultShield } from './RecordIcon';

const errors: Record<string, string> = {
  ALREADY_EXISTS:
    'A vault already exists on this device. It has been preserved.',
  UNLOCK_FAILED: 'The backup could not be unlocked. Check its master password.',
  INVALID_BACKUP: 'The backup is damaged or invalid.',
  UNSUPPORTED_FORMAT: 'This backup uses an unsupported format.',
  UNRESOLVED_CONFLICTS:
    'Resolve conflicts in Vault actions → Wi-Fi sync before exporting a backup.',
  LIMIT_EXCEEDED: 'The backup exceeds the supported size limit.',
  INTERRUPTED: 'The operation was interrupted. Try again.',
  LOCKED: 'Unlock the vault before exporting a backup.',
  BUSY: 'Wait for the current operation to finish.',
  PICKER_UNAVAILABLE: 'Android could not open the file picker.',
  NO_SOURCE: 'Choose a backup file again.',
  EXPORT_FAILED: 'The backup could not be saved.',
};

export function backupError(error: unknown) {
  const problem = error as { code?: string; message?: string } | null;
  if (problem?.code === 'PARTIAL_EXPORT' && problem.message)
    return problem.message;
  return (
    errors[problem?.code ?? ''] ??
    'The backup operation could not be completed.'
  );
}

function BackupAction({
  label,
  action,
  secondary = false,
  disabled = false,
}: {
  label: string;
  action: () => void;
  secondary?: boolean;
  disabled?: boolean;
}) {
  return (
    <Pressable
      accessibilityRole="button"
      accessibilityLabel={label}
      accessibilityState={{ disabled }}
      disabled={disabled}
      onPress={action}
      style={[
        styles.button,
        secondary && styles.secondary,
        disabled && styles.disabled,
      ]}
    >
      <Text style={secondary ? styles.secondaryText : styles.buttonText}>
        {label}
      </Text>
    </Pressable>
  );
}

export default function BackupScreen({
  restore,
  back,
  restored,
  exportBackup,
  exporting,
}: {
  restore: boolean;
  back: () => void;
  restored: () => void;
  exportBackup: () => void;
  exporting: boolean;
}) {
  const [file, setFile] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const blocked = busy || exporting;

  useEffect(() => {
    const listener = BackHandler.addEventListener('hardwareBackPress', () => {
      if (!blocked) back();
      return true;
    });
    return () => listener.remove();
  }, [back, blocked]);

  useEffect(() => {
    const listener = AppState.addEventListener('change', next => {
      if (next !== 'active') setPassword('');
    });
    return () => listener.remove();
  }, []);

  async function select() {
    setBusy(true);
    setError('');
    setFile('');
    setPassword('');
    try {
      setFile(await vault.chooseBackup());
    } catch (problem) {
      setError(backupError(problem));
    } finally {
      setBusy(false);
    }
  }

  async function recover() {
    setBusy(true);
    setError('');
    try {
      const result = vault.restoreBackup(password);
      setPassword('');
      await result;
      restored();
    } catch (problem) {
      setError(backupError(problem));
    } finally {
      setBusy(false);
    }
  }

  return (
    <View style={styles.screen}>
      <View style={styles.header}>
        <VaultShield />
        <Text style={styles.brand}>VigiPastore</Text>
      </View>
      <ScrollView
        contentContainerStyle={styles.content}
        keyboardShouldPersistTaps="handled"
      >
        <Pressable
          accessibilityRole="button"
          disabled={blocked}
          accessibilityLabel={restore ? 'Back' : 'All records'}
          onPress={back}
          style={styles.back}
        >
          <RecordIcon name="back" size={18} />
          <Text style={styles.secondaryText}>
            {restore ? 'Back' : 'All records'}
          </Text>
        </Pressable>
        <Text accessibilityRole="header" style={styles.title}>
          {restore ? 'Restore vault from backup' : 'Backup & restore'}
        </Text>
        {restore ? (
          <>
            <Text style={styles.body}>
              Choose an encrypted backup and enter its master password. This
              cannot reset a forgotten password.
            </Text>
            <BackupAction
              label="Choose backup file"
              action={select}
              secondary
              disabled={blocked}
            />
            {!!file && <Text style={styles.note}>{file}</Text>}
            <Text style={styles.label}>Backup master password</Text>
            <TextInput
              accessibilityLabel="Backup master password"
              value={password}
              onChangeText={setPassword}
              editable={!!file && !blocked}
              secureTextEntry
              autoCapitalize="none"
              autoCorrect={false}
              autoComplete="off"
              style={styles.input}
            />
            <BackupAction
              label={busy ? 'Please wait…' : 'Restore vault'}
              action={recover}
              disabled={blocked || !file || !password}
            />
          </>
        ) : (
          <>
            <Text style={styles.body}>
              Save an encrypted copy of this vault. You’ll need this vault’s
              master password to restore it.
            </Text>
            <BackupAction
              label={exporting ? 'Exporting…' : 'Export encrypted backup'}
              action={exportBackup}
              disabled={blocked}
            />
            <Text style={styles.body}>
              Choose where to save the backup. You’ll need to unlock your vault
              again when you return.
            </Text>
            <Text style={styles.note}>
              Restore is available during first-run setup on a device with no
              vault.
            </Text>
          </>
        )}
        {!!error && (
          <Text accessibilityLiveRegion="polite" style={styles.error}>
            {error}
          </Text>
        )}
      </ScrollView>
    </View>
  );
}

const styles = StyleSheet.create({
  screen: { flex: 1, backgroundColor: '#f8f9f6' },
  header: {
    minHeight: 64,
    flexDirection: 'row',
    alignItems: 'center',
    gap: 10,
    paddingHorizontal: 16,
    borderBottomWidth: 1,
    borderBottomColor: '#dde2db',
  },
  brand: { fontSize: 22, fontWeight: '700', color: '#203628' },
  content: {
    padding: 16,
    gap: 14,
    width: '100%',
    maxWidth: 480,
    alignSelf: 'center',
  },
  back: {
    minHeight: 44,
    flexDirection: 'row',
    alignItems: 'center',
    gap: 7,
    alignSelf: 'flex-start',
  },
  title: { fontSize: 25, fontWeight: '700', color: '#202b23' },
  body: { color: '#556256', fontSize: 15, lineHeight: 22 },
  note: {
    color: '#394239',
    backgroundColor: '#e8eee4',
    padding: 12,
    borderRadius: 8,
    lineHeight: 20,
  },
  label: { color: '#202b23', fontWeight: '600' },
  input: {
    minHeight: 48,
    paddingHorizontal: 12,
    borderWidth: 1,
    borderRadius: 7,
    borderColor: '#aab7a9',
    backgroundColor: '#fff',
    color: '#202b23',
  },
  button: {
    minHeight: 48,
    borderRadius: 7,
    padding: 10,
    justifyContent: 'center',
    alignItems: 'center',
    backgroundColor: '#246b2d',
  },
  secondary: {
    backgroundColor: '#fff',
    borderWidth: 1,
    borderColor: '#aab7a9',
  },
  buttonText: { color: '#fff', fontWeight: '700' },
  secondaryText: { color: '#24562e', fontWeight: '700' },
  error: { color: '#922a24' },
  disabled: { opacity: 0.55 },
});
