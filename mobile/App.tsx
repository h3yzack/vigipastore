import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  AppState,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  View,
} from 'react-native';
import { SafeAreaProvider, SafeAreaView } from 'react-native-safe-area-context';
import vault from './specs/NativeVault';
import { SyncScreen, useLanSync } from './SyncScreen';
import RecordsScreen, { Action } from './RecordsScreen';
import PairingScreen from './PairingScreen';
import BackupScreen, { backupError } from './BackupScreen';
import RecoveryScreen from './RecoveryScreen';
import { VaultShield } from './RecordIcon';

const errors: Record<string, string> = {
  ALREADY_EXISTS: 'A vault already exists on this device.',
  PASSWORD_MISMATCH: 'The master passwords do not match.',
  UNLOCK_FAILED: 'Unable to unlock. Check your master password.',
  UNSUPPORTED_FORMAT: 'This vault uses an unsupported format.',
  CREATION_UNAVAILABLE: 'Vault creation is unavailable in this build.',
  UNAVAILABLE: 'The vault could not be opened on this device.',
  BUSY: 'Wait for the current vault operation to finish.',
};

function VaultScreen() {
  const [status, setStatus] = useState('LOADING');
  const [busy, setBusy] = useState(false);
  const [password, setPassword] = useState('');
  const [confirmation, setConfirmation] = useState('');
  const [message, setMessage] = useState('');
  const [page, setPage] = useState<
    | 'records'
    | 'sync'
    | 'backup'
    | 'restore'
    | 'pairing'
    | 'rejoin'
    | 'rejoined'
    | 'recovery'
  >('records');
  const [exporting, setExporting] = useState(false);
  const [backupNotice, setBackupNotice] = useState('');
  const [removalNotice, setRemovalNotice] = useState(false);
  const [hasArchive, setHasArchive] = useState(false);
  const creating = status === 'MISSING';
  const disconnected = status === 'UNLOCKED_DISCONNECTED';
  const removalPending = status === 'UNLOCKED_REMOVAL_PENDING';
  const syncStopped = disconnected || removalPending;
  const unlocked = status === 'UNLOCKED' || status === 'UNLOCKED_READ_ONLY';
  const epoch = useRef(0);
  const onRemoved = useCallback((saved: boolean) => {
    setStatus(saved ? 'UNLOCKED_DISCONNECTED' : 'UNLOCKED_REMOVAL_PENDING');
  }, []);
  const sync = useLanSync(status === 'UNLOCKED', onRemoved);

  useEffect(() => {
    if (!unlocked) {
      setHasArchive(false);
      return;
    }
    let mounted = true;
    vault.hasRecoveryArchive().then(
      found => {
        if (mounted && AppState.currentState === 'active') setHasArchive(found);
      },
      () => {},
    );
    return () => {
      mounted = false;
    };
  }, [unlocked]);

  const retryRemoval = useCallback(async () => {
    const generation = epoch.current;
    try {
      const result = await vault.retryRemovalEvidence();
      if (
        result === 'UNLOCKED_DISCONNECTED' &&
        generation === epoch.current &&
        AppState.currentState === 'active'
      ) {
        setStatus(result);
      }
    } catch {
      // Keep the vault read-only and retry local storage again later.
    }
  }, []);

  useEffect(() => {
    if (!removalPending) return;
    const timer = setInterval(retryRemoval, 30_000);
    return () => clearInterval(timer);
  }, [removalPending, retryRemoval]);

  useEffect(() => {
    if (!disconnected) {
      setRemovalNotice(false);
      return;
    }
    const generation = epoch.current;
    vault.removalNotice().then(
      show => {
        if (generation === epoch.current && AppState.currentState === 'active')
          setRemovalNotice(show);
      },
      () => {},
    );
  }, [disconnected]);

  async function dismissRemovalNotice() {
    try {
      if (await vault.acknowledgeRemovalNotice()) setRemovalNotice(false);
    } catch {
      // Leave the notice visible so the user can retry acknowledging it.
    }
  }

  useEffect(() => {
    let mounted = true;
    const refresh = () => {
      const generation = epoch.current;
      vault.status().then(
        result => {
          if (
            mounted &&
            generation === epoch.current &&
            AppState.currentState === 'active'
          )
            setStatus(result);
        },
        () => {
          if (mounted && generation === epoch.current) setStatus('UNAVAILABLE');
        },
      );
    };
    refresh();
    const listener = AppState.addEventListener('change', next => {
      if (next === 'active') {
        refresh();
      } else {
        epoch.current++;
        setPassword('');
        setConfirmation('');
        setMessage('');
        setStatus('LOADING');
        setPage(current =>
          current === 'restore' ||
          current === 'pairing' ||
          current === 'rejoin' ||
          current === 'rejoined'
            ? current
            : 'records',
        );
      }
    });
    return () => {
      mounted = false;
      listener.remove();
    };
  }, []);

  async function submit() {
    const generation = epoch.current;
    setBusy(true);
    setMessage('');
    try {
      const operation = creating
        ? vault.create(password, confirmation)
        : vault.unlock(password);
      setPassword('');
      setConfirmation('');
      const result = await operation;
      const resultStatus = await vault.status();
      if (AppState.currentState !== 'active' || generation !== epoch.current)
        return;
      setStatus(resultStatus);
      if (errors[result]) setMessage(errors[result]);
    } catch {
      setMessage(errors.UNAVAILABLE);
    } finally {
      setBusy(false);
    }
  }

  function lock() {
    setPage('records');
    const generation = ++epoch.current;
    setStatus('LOADING');
    setMessage('');
    vault.lock().then(
      result => {
        if (generation === epoch.current) setStatus(result);
      },
      () => {
        if (generation === epoch.current) setStatus('UNAVAILABLE');
      },
    );
  }

  async function refreshWriteAccess() {
    const generation = epoch.current;
    const result = await vault.status();
    if (
      (result === 'UNLOCKED_READ_ONLY' ||
        result === 'UNLOCKED_DISCONNECTED' ||
        result === 'UNLOCKED_REMOVAL_PENDING') &&
      generation === epoch.current &&
      AppState.currentState === 'active'
    ) {
      setStatus(result);
    }
  }

  async function exportBackup() {
    setExporting(true);
    setBackupNotice('');
    try {
      const file = await vault.exportBackup();
      if (file) setBackupNotice(`Encrypted backup saved as ${file}.`);
    } catch (error) {
      setBackupNotice(backupError(error));
    } finally {
      setExporting(false);
    }
  }

  const banner = (
    <Text style={styles.banner}>
      Experimental build. Use test credentials only.
    </Text>
  );
  const feedback = !!backupNotice && (
    <Text accessibilityLiveRegion="polite" style={styles.backupNotice}>
      {backupNotice}
    </Text>
  );

  function leavePairing(rejoined = false) {
    const generation = epoch.current;
    setPage(rejoined ? 'rejoined' : 'records');
    setStatus('LOADING');
    vault.status().then(
      result => {
        if (AppState.currentState === 'active' && generation === epoch.current)
          setStatus(result);
      },
      () => {
        if (AppState.currentState === 'active' && generation === epoch.current)
          setStatus('UNAVAILABLE');
      },
    );
  }

  if (
    page === 'rejoin' ||
    (page === 'pairing' && (creating || status === 'LOADING'))
  ) {
    return (
      <SafeAreaView style={styles.safe}>
        {banner}
        <PairingScreen
          rejoin={page === 'rejoin'}
          back={() => leavePairing()}
          installed={() => leavePairing(page === 'rejoin')}
        />
      </SafeAreaView>
    );
  }

  if (unlocked || syncStopped || page === 'restore') {
    return (
      <SafeAreaView style={styles.safe}>
        {banner}
        {feedback}
        {disconnected && removalNotice && (
          <View style={styles.removalNotice}>
            <Text accessibilityLiveRegion="polite" style={styles.backupNotice}>
              This phone was removed from Wi-Fi sync.
            </Text>
            <Text style={styles.backupNotice}>
              Your local copy, including offline edits, is available to view.
            </Text>
            <Action
              label="Dismiss removal notice"
              caption="Dismiss"
              onPress={dismissRemovalNotice}
            />
          </View>
        )}
        {removalPending && page !== 'sync' && (
          <Text accessibilityLiveRegion="polite" style={styles.backupNotice}>
            Wi-Fi sync stopped. This phone could not save the removal yet.
          </Text>
        )}
        {page === 'sync' && (sync.status || syncStopped) ? (
          <SyncScreen
            key={syncStopped ? 'stopped' : 'connected'}
            sync={sync}
            disconnected={disconnected}
            removalPending={removalPending}
            retryRemoval={retryRemoval}
            rejoin={disconnected ? () => setPage('rejoin') : undefined}
            lock={lock}
            back={() => setPage('records')}
          />
        ) : page === 'rejoined' && unlocked ? (
          <ScrollView contentContainerStyle={styles.lockedContent}>
            <View style={styles.card}>
              <VaultShield size={48} />
              <Text accessibilityRole="header" style={styles.title}>
                Vault rejoined
              </Text>
              <Text style={styles.description}>
                This phone is using the verified vault. You can review your
                saved offline changes here or in Recovery later.
              </Text>
              <Action
                label="Review recovery archive"
                primary
                onPress={() => setPage('recovery')}
              />
              <Action label="Go to vault" onPress={() => setPage('records')} />
            </View>
          </ScrollView>
        ) : page === 'recovery' && unlocked ? (
          <RecoveryScreen
            back={() => setPage('records')}
            readOnly={status === 'UNLOCKED_READ_ONLY'}
          />
        ) : page !== 'backup' && page !== 'restore' ? (
          <RecordsScreen
            syncRevision={sync.revision}
            conflictCount={sync.status?.conflicts.length}
            openSync={
              sync.status || syncStopped
                ? () => {
                    setPage('sync');
                    if (!syncStopped) sync.refresh();
                  }
                : undefined
            }
            readOnly={status === 'UNLOCKED_READ_ONLY' || syncStopped}
            disconnected={syncStopped}
            refreshWriteAccess={refreshWriteAccess}
            lock={lock}
            openRecovery={
              unlocked && hasArchive ? () => setPage('recovery') : undefined
            }
            openBackup={() => {
              setBackupNotice('');
              setPage('backup');
            }}
          />
        ) : (
          <BackupScreen
            restore={page === 'restore'}
            exporting={exporting}
            exportBackup={exportBackup}
            back={() => {
              if (page === 'restore') vault.clearBackupSelection();
              setBackupNotice('');
              setPage('records');
            }}
            restored={() => {
              setStatus('LOCKED');
              setPage('records');
              setBackupNotice(
                'Vault restored. Unlock it using the backup’s master password.',
              );
            }}
          />
        )}
      </SafeAreaView>
    );
  }

  return (
    <SafeAreaView style={styles.safe}>
      {banner}
      {feedback}
      <View style={styles.header}>
        <VaultShield />
        <Text style={styles.brand}>VigiPastore</Text>
      </View>
      <ScrollView
        contentContainerStyle={styles.lockedContent}
        keyboardShouldPersistTaps="handled"
      >
        <View style={styles.card}>
          <View style={styles.lockBadge}>
            <VaultShield size={48} />
          </View>
          {status === 'LOCKED' || creating ? (
            <>
              <Text accessibilityRole="header" style={styles.title}>
                {creating ? 'Create your vault' : 'Unlock your vault'}
              </Text>
              <Text style={styles.description}>
                {creating
                  ? 'Choose a master password for this device’s vault.'
                  : 'Enter your master password to unlock your local vault.'}
              </Text>
              <View style={styles.field}>
                <Text style={styles.label}>Master password</Text>
                <TextInput
                  accessibilityLabel="Master password"
                  value={password}
                  onChangeText={setPassword}
                  secureTextEntry
                  autoCorrect={false}
                  autoCapitalize="none"
                  autoComplete="off"
                  editable={!busy}
                  style={styles.input}
                />
              </View>
              {creating && (
                <View style={styles.field}>
                  <Text style={styles.label}>Confirm master password</Text>
                  <TextInput
                    accessibilityLabel="Confirm master password"
                    value={confirmation}
                    onChangeText={setConfirmation}
                    secureTextEntry
                    autoCorrect={false}
                    autoCapitalize="none"
                    autoComplete="off"
                    editable={!busy}
                    style={styles.input}
                  />
                </View>
              )}
              {!!message && (
                <Text accessibilityLiveRegion="polite" style={styles.error}>
                  {message}
                </Text>
              )}
              <Pressable
                accessibilityRole="button"
                accessibilityLabel={creating ? 'Create vault' : 'Unlock vault'}
                accessibilityState={{
                  disabled: busy || !password || (creating && !confirmation),
                  busy,
                }}
                disabled={busy || !password || (creating && !confirmation)}
                style={[
                  styles.submit,
                  (busy || !password || (creating && !confirmation)) &&
                    styles.disabled,
                ]}
                onPress={submit}
              >
                <Text style={styles.submitLabel}>
                  {busy
                    ? creating
                      ? 'Creating vault…'
                      : 'Unlocking…'
                    : creating
                    ? 'Create vault'
                    : 'Unlock vault'}
                </Text>
              </Pressable>
              {creating && (
                <View style={styles.setupActions}>
                  <Pressable
                    accessibilityRole="button"
                    disabled={busy}
                    style={[styles.setupLink, styles.firstSetupLink]}
                    onPress={() => {
                      setPassword('');
                      setConfirmation('');
                      setMessage('');
                      setPage('pairing');
                    }}
                  >
                    <Text style={styles.restoreLabel}>Pair with a Device</Text>
                  </Pressable>
                  <Pressable
                    accessibilityRole="button"
                    disabled={busy}
                    style={[styles.setupLink, styles.lastSetupLink]}
                    onPress={() => {
                      setPassword('');
                      setConfirmation('');
                      setMessage('');
                      setBackupNotice('');
                      setPage('restore');
                    }}
                  >
                    <Text style={styles.restoreLabel}>
                      Restore vault from backup
                    </Text>
                  </Pressable>
                </View>
              )}
            </>
          ) : (
            <Text accessibilityLiveRegion="polite" style={styles.description}>
              {status === 'LOADING'
                ? 'Checking local vault…'
                : errors.UNAVAILABLE}
            </Text>
          )}
        </View>
      </ScrollView>
    </SafeAreaView>
  );
}

export default function App() {
  return (
    <SafeAreaProvider>
      <VaultScreen />
    </SafeAreaProvider>
  );
}

const styles = StyleSheet.create({
  safe: { flex: 1, backgroundColor: '#f8f9f6' },
  header: {
    minHeight: 64,
    paddingHorizontal: 16,
    flexDirection: 'row',
    gap: 12,
    alignItems: 'center',
  },
  lockedContent: {
    flexGrow: 1,
    paddingHorizontal: 24,
    paddingTop: 46,
    paddingBottom: 30,
  },
  card: { width: '100%', maxWidth: 420, alignSelf: 'center', gap: 14 },
  banner: {
    paddingHorizontal: 16,
    paddingVertical: 6,
    backgroundColor: '#f4ebcf',
    color: '#51421d',
  },
  brand: { fontSize: 22, fontWeight: '700', color: '#203628' },
  lockBadge: { alignSelf: 'flex-start' },
  title: { fontSize: 26, fontWeight: '700', color: '#17241a' },
  description: { fontSize: 15, color: '#394239' },
  field: { gap: 5 },
  label: { fontSize: 13, color: '#394239' },
  input: {
    minHeight: 48,
    backgroundColor: '#fff',
    borderColor: '#aab7a9',
    borderWidth: 1,
    borderRadius: 7,
    paddingHorizontal: 12,
    color: '#17241a',
  },
  submit: {
    minHeight: 48,
    paddingHorizontal: 12,
    paddingVertical: 10,
    backgroundColor: '#246b2d',
    borderRadius: 7,
    justifyContent: 'center',
    alignItems: 'center',
  },
  submitLabel: { color: '#fff', fontWeight: '700' },
  disabled: { opacity: 0.55 },
  error: { color: '#922a24' },
  backupNotice: { padding: 12, color: '#24562e', backgroundColor: '#e8eee4' },
  removalNotice: { paddingHorizontal: 12, backgroundColor: '#e8eee4' },
  setupActions: { marginTop: -8 },
  setupLink: { minHeight: 44, paddingVertical: 4 },
  firstSetupLink: { justifyContent: 'flex-end' },
  lastSetupLink: { justifyContent: 'flex-start' },
  restoreLabel: { color: '#24562e', fontWeight: '600' },
});
