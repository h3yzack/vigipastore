import React, { useEffect, useState } from 'react';
import {
  AppState,
  Button,
  StyleSheet,
  Text,
  TextInput,
  View,
} from 'react-native';
import { SafeAreaProvider, SafeAreaView } from 'react-native-safe-area-context';
import vault from './specs/NativeVault';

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
  const creating = status === 'MISSING';

  useEffect(() => {
    let mounted = true;
    const refresh = () => {
      vault.status().then(
        result => {
          if (mounted && AppState.currentState === 'active') setStatus(result);
        },
        () => {
          if (mounted) setStatus('UNAVAILABLE');
        },
      );
    };
    refresh();
    const listener = AppState.addEventListener('change', next => {
      if (next === 'active') {
        refresh();
      } else {
        setPassword('');
        setConfirmation('');
        setStatus('LOADING');
      }
    });
    return () => {
      mounted = false;
      listener.remove();
    };
  }, []);

  async function submit() {
    setBusy(true);
    setMessage('');
    try {
      const operation = creating
        ? vault.create(password, confirmation)
        : vault.unlock(password);
      setPassword('');
      setConfirmation('');
      const result = await operation;
      if (AppState.currentState !== 'active') return;
      setStatus(await vault.status());
      if (errors[result]) setMessage(errors[result]);
    } catch {
      setMessage(errors.UNAVAILABLE);
    } finally {
      setBusy(false);
    }
  }

  return (
    <SafeAreaView style={styles.safe}>
      <View style={styles.card}>
        <Text style={styles.brand}>VigiPastore</Text>
        <Text>Experimental build. Use test credentials only.</Text>
        {status === 'UNLOCKED' ? (
          <>
            <Text accessibilityRole="header" style={styles.title}>
              Vault unlocked
            </Text>
            <Button
              title="Lock vault"
              onPress={() => {
                vault.lock().then(setStatus, () => setStatus('UNAVAILABLE'));
              }}
            />
          </>
        ) : status === 'LOCKED' || creating ? (
          <>
            <Text accessibilityRole="header" style={styles.title}>
              {creating ? 'Create your vault' : 'Unlock your vault'}
            </Text>
            <TextInput
              accessibilityLabel="Master password"
              placeholder="Master password"
              value={password}
              onChangeText={setPassword}
              secureTextEntry
              autoCorrect={false}
              autoCapitalize="none"
              autoComplete="off"
              editable={!busy}
              style={styles.input}
            />
            {creating && (
              <TextInput
                accessibilityLabel="Confirm master password"
                placeholder="Confirm master password"
                value={confirmation}
                onChangeText={setConfirmation}
                secureTextEntry
                autoCorrect={false}
                autoCapitalize="none"
                autoComplete="off"
                editable={!busy}
                style={styles.input}
              />
            )}
            <Button
              title={
                busy ? 'Working…' : creating ? 'Create vault' : 'Unlock vault'
              }
              disabled={busy || !password || (creating && !confirmation)}
              onPress={() => void submit()}
            />
          </>
        ) : (
          <Text>
            {status === 'LOADING'
              ? 'Checking local vault…'
              : errors.UNAVAILABLE}
          </Text>
        )}
        {!!message && (
          <Text accessibilityLiveRegion="polite" style={styles.error}>
            {message}
          </Text>
        )}
      </View>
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
  safe: { flex: 1, backgroundColor: '#f5f7f2' },
  card: {
    width: '100%',
    maxWidth: 480,
    alignSelf: 'center',
    padding: 24,
    gap: 16,
  },
  brand: { fontSize: 20, fontWeight: '700', color: '#245033' },
  title: { fontSize: 26, fontWeight: '600', color: '#17241a' },
  input: {
    backgroundColor: '#fff',
    borderColor: '#a9b5aa',
    borderWidth: 1,
    borderRadius: 8,
    padding: 12,
    color: '#17241a',
  },
  error: { color: '#922a24' },
});
