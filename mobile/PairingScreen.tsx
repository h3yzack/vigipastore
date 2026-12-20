import React, { useCallback, useEffect, useRef, useState } from 'react';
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
import { VaultShield } from './RecordIcon';
import vault from './specs/NativeVault';

type Status = {
  stage:
    | 'idle'
    | 'connecting'
    | 'confirm'
    | 'waiting'
    | 'pending'
    | 'paired'
    | 'connected'
    | 'disconnected'
    | 'removalPending'
    | 'failed'
    | 'downloading'
    | 'transferReady'
    | 'transferWaiting'
    | 'transferFailed';
  code?: string;
  received?: number;
  total?: number;
};

export default function PairingScreen({
  back,
  installed,
  rejoin = false,
}: {
  back: () => void;
  installed: () => void;
  rejoin?: boolean;
}) {
  const [status, setStatus] = useState<Status>();
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);
  const [password, setPassword] = useState('');
  const autoStarted = useRef(false);
  const firstScan = useRef(true);
  const active = useRef(true);
  const importing = useRef(false);
  const cancelling = useRef(false);
  useEffect(() => {
    active.current = true;
    let mounted = true;
    const listener = AppState.addEventListener('change', state => {
      if (state !== 'active') {
        autoStarted.current = false;
        setPassword('');
        setMessage('');
      }
    });
    let timer: ReturnType<typeof setTimeout>;
    async function poll() {
      if (AppState.currentState === 'active') {
        try {
          const result: Status = JSON.parse(await vault.pairingStatus());
          if (mounted && AppState.currentState === 'active') setStatus(result);
        } catch {
          if (mounted && AppState.currentState === 'active') {
            setStatus(undefined);
            setMessage(
              'Pairing is unavailable. Check the device’s secure storage.',
            );
          }
        }
      } else if (mounted) setStatus(undefined);
      if (mounted) timer = setTimeout(poll, 400);
    }
    poll();
    return () => {
      mounted = false;
      active.current = false;
      listener.remove();
      clearTimeout(timer);
      vault.cancelPairing();
    };
  }, []);

  const run = useCallback(
    async (action: () => Promise<unknown>, failure: string) => {
      if (cancelling.current) return;
      setBusy(true);
      setMessage('');
      try {
        const result = await action();
        // After an incomplete scan, native status tells us whether a saved
        // pairing can be recovered or the user needs a fresh invitation.
        if (result === false) setMessage(failure);
        if (result === 'ALREADY_PAIRED') {
          setMessage(
            'Already paired. Your saved pairing is still on this phone.',
          );
        }
      } catch (error) {
        const code = (error as { code?: string }).code;
        setMessage(
          code === 'INVALID_QR'
            ? 'Scan a VigiPastore pairing invitation.'
            : failure,
        );
      } finally {
        setBusy(false);
      }
    },
    [],
  );

  const scanInvitation = useCallback(
    () =>
      run(
        () => vault.scanPairingInvitation(),
        'Could not open the pairing scanner. Try scanning the invitation again.',
      ),
    [run],
  );

  useEffect(() => {
    if (
      !rejoin ||
      !firstScan.current ||
      !status ||
      AppState.currentState !== 'active'
    )
      return;
    firstScan.current = false;
    if (status.stage === 'idle' || status.stage === 'failed') scanInvitation();
  }, [rejoin, status, scanInvitation]);

  useEffect(() => {
    const waitingForMac = status?.stage === 'transferWaiting';
    const paired = status?.stage === 'paired' || status?.stage === 'connected';
    if (busy || cancelling.current || AppState.currentState !== 'active')
      return;
    if (!waitingForMac && (!paired || autoStarted.current)) return;

    const download = () => {
      if (cancelling.current || AppState.currentState !== 'active') return;
      autoStarted.current = true;
      setBusy(true);
      setMessage('');
      vault
        .downloadFirstVault()
        .catch(() => {
          if (active.current && AppState.currentState === 'active')
            setMessage('Could not start the download. Try again.');
        })
        .finally(() => {
          if (active.current) setBusy(false);
        });
    };
    if (!waitingForMac) {
      download();
      return;
    }
    // Retry slowly while the Mac is unlocked but waiting for preparation.
    const timer = setTimeout(download, 25_000);
    return () => clearTimeout(timer);
  }, [status?.stage, busy]);

  async function cancelTransfer() {
    if (cancelling.current) return;
    cancelling.current = true;
    setBusy(true);
    setPassword('');
    try {
      if (!(await vault.cancelFirstTransfer())) throw new Error();
      if (active.current) back();
    } catch {
      cancelling.current = false;
      if (active.current) {
        setBusy(importing.current);
        setMessage(
          rejoin
            ? 'Could not cancel rejoining. Try again.'
            : 'Could not cancel the transfer. Try again.',
        );
      }
    }
  }

  async function install() {
    if (importing.current || cancelling.current) return;
    importing.current = true;
    setBusy(true);
    setMessage('');
    const operation = vault.installFirstVault(password);
    setPassword('');
    try {
      const result = await operation;
      if (rejoin && result === 'INSTALLED') {
        if (active.current && !cancelling.current) installed();
        return;
      }
      if (rejoin && result === 'REJOIN_INTERRUPTED') {
        if (active.current && !cancelling.current) back();
        return;
      }
      if (
        !active.current ||
        cancelling.current ||
        AppState.currentState !== 'active'
      )
        return;
      if (result === 'INSTALLED') installed();
      else if (result === 'WRONG_PASSWORD')
        setMessage('That master password could not unlock the vault.');
      else if (rejoin)
        setMessage('Could not verify and activate the vault. Try again.');
    } catch {
      if (
        active.current &&
        !cancelling.current &&
        AppState.currentState === 'active'
      )
        setMessage(
          rejoin
            ? 'Could not verify and activate the vault. Try again.'
            : 'Could not import the vault. Try again.',
        );
    } finally {
      importing.current = false;
      if (active.current && !cancelling.current) setBusy(false);
    }
  }

  useEffect(() => {
    if (!rejoin) return;
    const listener = BackHandler.addEventListener('hardwareBackPress', () => {
      cancelTransfer();
      return true;
    });
    return () => listener.remove();
  });

  const transferConnecting =
    status?.stage === 'connecting' && autoStarted.current;
  const paired =
    status?.stage === 'paired' ||
    status?.stage === 'connected' ||
    transferConnecting;
  const transferReady = status?.stage === 'transferReady';
  const downloading = status?.stage === 'downloading';
  const retry =
    status?.stage === 'transferWaiting' || status?.stage === 'transferFailed';
  const pending = status?.stage === 'pending';
  const disconnected = status?.stage === 'disconnected';
  const removalPending = status?.stage === 'removalPending';
  const confirming = status?.stage === 'confirm';
  const working =
    status?.stage === 'waiting' ||
    (status?.stage === 'connecting' && !transferConnecting);
  const scan = status?.stage === 'idle' || status?.stage === 'failed';

  return (
    <>
      <PairingHeader />
      <ScrollView
        contentContainerStyle={styles.content}
        keyboardShouldPersistTaps="handled"
      >
        <View style={styles.card}>
          <Pressable
            accessibilityRole="button"
            onPress={() => {
              if (rejoin || importing.current) cancelTransfer();
              else back();
            }}
            style={styles.link}
          >
            <Text style={styles.linkText}>
              {rejoin ? 'Cancel rejoin' : '← Back'}
            </Text>
          </Pressable>
          <VaultShield size={48} />
          <Text accessibilityRole="header" style={styles.title}>
            {removalPending
              ? 'Sync paused'
              : disconnected
              ? 'Sync disconnected'
              : transferReady
              ? rejoin
                ? 'Verify and rejoin'
                : 'Import your vault'
              : paired || downloading || retry
              ? 'Device paired'
              : confirming
              ? 'Confirm pairing'
              : rejoin
              ? 'Rejoin vault'
              : 'Pair with a Device'}
          </Text>
          {scan && (
            <Text style={styles.body}>
              On the other device, open Settings → Devices and choose Pair a
              Device.
            </Text>
          )}
          {disconnected && (
            <Text accessibilityLiveRegion="polite" style={styles.body}>
              {rejoin
                ? 'This pairing was removed before rejoining finished. Your encrypted archive is safe. Go back and rejoin with a new pairing QR.'
                : 'This phone was removed from Wi-Fi sync.'}
            </Text>
          )}
          {removalPending && (
            <Text accessibilityLiveRegion="polite" style={styles.body}>
              This phone could not save the removal yet.
            </Text>
          )}
          {confirming && (
            <>
              <Text style={styles.body}>
                Compare this code with the one on the other device.
              </Text>
              <Text style={styles.code}>{status.code}</Text>
              <Text style={styles.body}>
                Approve on both devices only if the codes match.
              </Text>
              <Action
                label="Codes match"
                disabled={!status.code}
                onPress={() =>
                  run(
                    () => vault.approvePairing(status.code ?? ''),
                    'This invitation is no longer active. Scan a new code.',
                  )
                }
              />
            </>
          )}
          {working && (
            <Text accessibilityLiveRegion="polite" style={styles.body}>
              {status.stage === 'waiting'
                ? 'Waiting for the other device to confirm…'
                : 'Connecting to the other device…'}
            </Text>
          )}
          {paired && (
            <Text style={styles.body}>
              Connecting to download the encrypted vault…
            </Text>
          )}
          {downloading && (
            <Text accessibilityLiveRegion="polite" style={styles.body}>
              Downloading encrypted vault…{' '}
              {Math.floor(((status.received ?? 0) / (status.total || 1)) * 100)}
              %
            </Text>
          )}
          {retry && (
            <Text accessibilityLiveRegion="polite" style={styles.body}>
              {status.stage === 'transferWaiting'
                ? 'Waiting for your paired device to prepare the vault. Keep both apps open. If preparation failed, retry in Settings → Devices on your paired device.'
                : 'Keep both apps open on the same network and unlock the vault on your paired device.'}
            </Text>
          )}
          {transferReady && (
            <>
              <Text style={styles.body}>
                {rejoin
                  ? 'Enter the master password used on the paired device. The downloaded vault will become active after verification.'
                  : 'Enter your existing master password to import the vault on this device.'}
              </Text>
              <TextInput
                accessibilityLabel="Master password"
                placeholder="Master password"
                placeholderTextColor="#687269"
                secureTextEntry
                autoCapitalize="none"
                autoCorrect={false}
                autoComplete="off"
                value={password}
                onChangeText={setPassword}
                editable={!busy}
                style={styles.input}
              />
              <Action
                label={rejoin ? 'Verify and rejoin' : 'Import vault'}
                disabled={busy || !password}
                onPress={install}
              />
            </>
          )}
          {pending && (
            <Text style={styles.body}>
              Check the connection to finish confirming your saved pairing.
            </Text>
          )}
          {!!message && (
            <Text accessibilityLiveRegion="polite" style={styles.error}>
              {message}
            </Text>
          )}
          {status?.stage === 'failed' && !message && (
            <Text accessibilityLiveRegion="polite" style={styles.error}>
              Pairing could not be completed. Keep the other device unlocked and
              scan a new invitation.
            </Text>
          )}
          {scan && (
            <Action
              label="Scan pairing QR"
              disabled={busy}
              onPress={scanInvitation}
            />
          )}
          {pending && (
            <Action
              label="Check connection"
              disabled={busy}
              onPress={() =>
                run(
                  () => vault.checkPairingConnection(),
                  'Could not verify the paired device. Keep both apps open on the same network and the other vault unlocked.',
                )
              }
            />
          )}
          {(retry || (paired && !!message)) && (
            <Action
              label="Retry download"
              disabled={busy}
              onPress={() =>
                run(
                  () => vault.downloadFirstVault(),
                  'Could not start the download. Try again.',
                )
              }
            />
          )}
          {!rejoin && (paired || downloading || transferReady || retry) && (
            <Pressable
              accessibilityRole="button"
              style={styles.link}
              onPress={() => {
                cancelTransfer();
              }}
            >
              <Text style={styles.linkText}>Cancel transfer</Text>
            </Pressable>
          )}
          {(pending || (!rejoin && (confirming || working))) && (
            <Pressable
              accessibilityRole="button"
              disabled={pending && busy}
              style={styles.link}
              onPress={() => {
                if (pending) {
                  run(
                    () => vault.discardPendingPairing(),
                    'Could not discard the pending pairing.',
                  );
                } else {
                  vault.cancelPairing();
                  setMessage(
                    'Pairing cancelled. Scan a new invitation to try again.',
                  );
                }
              }}
            >
              <Text style={styles.linkText}>
                {pending ? 'Discard pending pairing' : 'Cancel pairing'}
              </Text>
            </Pressable>
          )}
        </View>
      </ScrollView>
    </>
  );
}

function PairingHeader() {
  return (
    <View style={styles.header}>
      <VaultShield />
      <Text style={styles.brand}>VigiPastore</Text>
    </View>
  );
}

function Action({
  label,
  onPress,
  disabled,
}: {
  label: string;
  onPress: () => void;
  disabled: boolean;
}) {
  return (
    <Pressable
      accessibilityRole="button"
      accessibilityState={{ disabled }}
      disabled={disabled}
      onPress={onPress}
      style={[styles.button, disabled && styles.disabled]}
    >
      <Text style={styles.buttonText}>{label}</Text>
    </Pressable>
  );
}

const styles = StyleSheet.create({
  header: {
    minHeight: 64,
    paddingHorizontal: 16,
    flexDirection: 'row',
    gap: 12,
    alignItems: 'center',
  },
  brand: { fontSize: 22, fontWeight: '700', color: '#203628' },
  content: {
    paddingHorizontal: 24,
    paddingTop: 24,
    paddingBottom: 30,
    flexGrow: 1,
  },
  card: { width: '100%', maxWidth: 420, alignSelf: 'center', gap: 14 },
  title: { fontSize: 26, fontWeight: '700', color: '#17241a' },
  body: { fontSize: 15, color: '#394239' },
  code: {
    fontFamily: 'monospace',
    fontSize: 28,
    letterSpacing: 3,
    color: '#17241a',
    backgroundColor: '#e8eee4',
    borderRadius: 7,
    padding: 14,
  },
  button: {
    minHeight: 48,
    padding: 10,
    backgroundColor: '#246b2d',
    borderRadius: 7,
    justifyContent: 'center',
    alignItems: 'center',
  },
  buttonText: { color: '#fff', fontWeight: '700' },
  disabled: { opacity: 0.55 },
  link: { minHeight: 44, justifyContent: 'center', alignSelf: 'flex-start' },
  linkText: { color: '#24562e', fontWeight: '600' },
  input: {
    minHeight: 48,
    paddingHorizontal: 12,
    borderWidth: 1,
    borderColor: '#687269',
    borderRadius: 7,
    color: '#17241a',
  },
  error: { color: '#922a24' },
});
