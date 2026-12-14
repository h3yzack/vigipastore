import React, { useEffect, useState } from 'react';
import {
  AppState,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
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
    | 'failed';
  code?: string;
};

export default function PairingScreen({ back }: { back: () => void }) {
  const [status, setStatus] = useState<Status>();
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    let mounted = true;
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
      clearTimeout(timer);
      vault.cancelPairing();
    };
  }, []);

  async function run(action: () => Promise<unknown>, failure: string) {
    setBusy(true);
    setMessage('');
    try {
      const result = await action();
      // After an incomplete scan, native status tells us whether a saved
      // pairing can be recovered or the user needs a fresh invitation.
      if (result === false) setMessage(failure);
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
  }

  const paired = status?.stage === 'paired' || status?.stage === 'connected';
  const pending = status?.stage === 'pending';
  const confirming = status?.stage === 'confirm';
  const working = status?.stage === 'waiting' || status?.stage === 'connecting';
  const scan = status?.stage === 'idle' || status?.stage === 'failed';

  return (
    <>
      <View style={styles.header}>
        <VaultShield />
        <Text style={styles.brand}>VigiPastore</Text>
      </View>
      <ScrollView contentContainerStyle={styles.content}>
        <View style={styles.card}>
          <Pressable
            accessibilityRole="button"
            onPress={back}
            style={styles.link}
          >
            <Text style={styles.linkText}>← Back</Text>
          </Pressable>
          <VaultShield size={48} />
          <Text accessibilityRole="header" style={styles.title}>
            {paired
              ? 'Device paired'
              : confirming
              ? 'Confirm pairing'
              : 'Pair with a Device'}
          </Text>
          {scan && (
            <Text style={styles.body}>
              On the other device, open Settings → Devices and choose Pair a
              Device.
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
              Your device is paired. Vault transfer is pending.
            </Text>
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
          {status?.stage === 'connected' && (
            <Text accessibilityLiveRegion="polite" style={styles.linkText}>
              Connected to your paired device.
            </Text>
          )}
          {scan && (
            <Action
              label="Scan pairing QR"
              disabled={busy}
              onPress={() =>
                run(
                  () => vault.scanPairingInvitation(),
                  'Could not open the pairing scanner. Try scanning the invitation again.',
                )
              }
            />
          )}
          {(paired || pending) && (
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
          {(confirming || working || pending) && (
            <Pressable
              accessibilityRole="button"
              style={styles.link}
              onPress={() => {
                vault.cancelPairing();
                if (pending)
                  run(
                    () => vault.discardPendingPairing(),
                    'Could not discard the pending pairing.',
                  );
                else
                  setMessage(
                    'Pairing cancelled. Scan a new invitation to try again.',
                  );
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
  error: { color: '#922a24' },
});
