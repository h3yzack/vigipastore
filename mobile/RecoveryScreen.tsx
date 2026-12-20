import React, { useEffect, useRef, useState } from 'react';
import {
  AppState,
  BackHandler,
  FlatList,
  ScrollView,
  Text,
  TextInput,
  View,
} from 'react-native';
import { Action, styles } from './RecordsScreen';
import vault from './specs/NativeVault';

type Archive = { id: string; createdAt: number };
type RecoveryStatus =
  | 'matching'
  | 'different'
  | 'deleted'
  | 'conflict'
  | 'archiveOnly';
type Row = {
  id: string;
  title: string;
  token: string;
  version: string;
  status: RecoveryStatus;
};
type Fields = {
  title: string;
  login: string;
  password: string;
  website: string;
  notes: string;
  tags: string[];
};
type Comparison = Row & { archived: Fields; current: Fields | null };
type Selection = Pick<Row, 'id' | 'token'>;

const labels: Record<RecoveryStatus, string> = {
  matching: 'Matches current vault',
  different: 'Differs from current vault',
  deleted: 'Deleted in current vault',
  conflict: 'Conflict in current vault',
  archiveOnly: 'Only in archive',
};
const maxSelections = 64;

export default function RecoveryScreen({
  back,
  readOnly = false,
}: {
  back: () => void;
  readOnly?: boolean;
}) {
  const [archives, setArchives] = useState<Archive[]>([]);
  const [archiveId, setArchiveId] = useState('');
  const [password, setPassword] = useState('');
  const [rows, setRows] = useState<Row[] | null>(null);
  const [comparison, setComparison] = useState<Comparison | null>(null);
  const [selected, setSelected] = useState<Selection[]>([]);
  const [revealed, setRevealed] = useState(false);
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(true);
  const mounted = useRef(true);
  const live = () => mounted.current && AppState.currentState === 'active';

  useEffect(() => {
    mounted.current = true;
    async function loadArchives() {
      try {
        const available: Archive[] = JSON.parse(
          await vault.listRecoveryArchives(),
        );
        if (live()) {
          setArchives(available);
          setArchiveId(available[0]?.id ?? '');
        }
      } catch {
        if (live())
          setMessage(
            'Could not read the archive list. Reopen Recovery to retry.',
          );
      } finally {
        if (live()) setBusy(false);
      }
    }
    loadArchives();
    return () => {
      mounted.current = false;
      vault.closeRecoveryArchive();
    };
  }, []);

  function close() {
    if (busy) return;
    setRevealed(false);
    if (comparison) {
      setComparison(null);
      return;
    }
    back();
  }

  useEffect(() => {
    const listener = BackHandler.addEventListener('hardwareBackPress', () => {
      close();
      return true;
    });
    return () => listener.remove();
  });

  async function loadRows() {
    const next: Row[] = JSON.parse(await vault.listRecoveryRecords());
    if (live()) setRows(next);
  }

  async function unlock() {
    if (busy || !archiveId || !password) return;
    setBusy(true);
    setMessage('');
    setPassword('');
    try {
      const result = await vault.openRecoveryArchive(archiveId, password);
      if (!live()) return;
      if (result === 'UNLOCK_FAILED') {
        setMessage('Could not unlock the archive. Check its master password.');
        return;
      }
      if (result !== 'OPENED') throw new Error();
      await loadRows();
    } catch (error) {
      if (live()) {
        vault.closeRecoveryArchive();
        setMessage(
          (error as { code?: string }).code === 'UNLOCK_FAILED'
            ? 'Could not unlock the archive. Check its master password.'
            : 'Could not open the archive. Try again.',
        );
      }
    } finally {
      if (live()) setBusy(false);
    }
  }

  async function compare(row: Row) {
    if (busy) return;
    setBusy(true);
    setMessage('');
    setRevealed(false);
    try {
      const next: Comparison = JSON.parse(
        await vault.readRecoveryRecord(row.id),
      );
      if (live()) {
        setComparison(next);
        setSelected(items =>
          items.filter(
            item => item.id !== next.id || item.token === next.token,
          ),
        );
      }
    } catch {
      if (live()) setMessage('Could not compare this record. Try again.');
    } finally {
      if (live()) setBusy(false);
    }
  }

  async function importSelected() {
    if (busy || readOnly || !selected.length) return;
    setBusy(true);
    setMessage('');
    try {
      const result = await vault.importRecoveryRecords(
        JSON.stringify(selected),
      );
      if (!live()) return;
      if (result !== 'IMPORTED' && result !== 'CHANGED') throw new Error();
      setSelected([]);
      if (result === 'CHANGED') {
        setMessage(
          'The vault changed. Compare the updated versions and select records again.',
        );
        await loadRows().catch(() => {});
      } else {
        setMessage('Selected records imported as new records.');
      }
    } catch {
      if (live())
        setMessage('Could not import the selected records. Try again.');
    } finally {
      if (live()) setBusy(false);
    }
  }

  const notice = !!message && (
    <Text accessibilityLiveRegion="polite" style={styles.value}>
      {message}
    </Text>
  );
  const chosen = comparison && selected.some(row => row.id === comparison.id);
  const atSelectionLimit = selected.length >= maxSelections;
  return (
    <View style={styles.screen}>
      <View style={styles.header}>
        <Action
          label="Back"
          icon="back"
          iconOnly
          disabled={busy}
          onPress={close}
        />
        <Text accessibilityRole="header" style={styles.title}>
          {comparison ? 'Compare record' : 'Recovery'}
        </Text>
      </View>
      {comparison ? (
        <ScrollView key={comparison.id} contentContainerStyle={styles.content}>
          <Text style={styles.recordTitle}>{comparison.title}</Text>
          <Text style={styles.value}>{labels[comparison.status]}</Text>
          <Version
            name="Archived version"
            fields={comparison.archived}
            revealed={revealed}
          />
          {comparison.current ? (
            <Version
              name="Current vault"
              fields={comparison.current}
              revealed={revealed}
            />
          ) : (
            <View style={styles.field}>
              <Text style={styles.recordTitle}>Current vault</Text>
              <Text style={styles.value}>{labels[comparison.status]}</Text>
              {comparison.status === 'conflict' && (
                <Text style={styles.label}>
                  Open Vault actions → Wi-Fi sync to review the current
                  conflict.
                </Text>
              )}
            </View>
          )}
          <Action
            label={revealed ? 'Hide credentials' : 'Reveal credentials'}
            onPress={() => setRevealed(!revealed)}
          />
          {!readOnly && (
            <Action
              label={chosen ? 'Remove selection' : 'Select archived version'}
              primary={!chosen}
              disabled={atSelectionLimit && !chosen}
              onPress={() =>
                setSelected(items =>
                  chosen
                    ? items.filter(row => row.id !== comparison.id)
                    : [
                        ...items,
                        { id: comparison.id, token: comparison.token },
                      ],
                )
              }
            />
          )}
          {!readOnly && atSelectionLimit && !chosen && (
            <Text style={styles.label}>
              You can import up to {maxSelections} versions at a time.
            </Text>
          )}
        </ScrollView>
      ) : rows ? (
        <FlatList
          data={rows}
          keyExtractor={row => row.id}
          contentContainerStyle={styles.content}
          ListHeaderComponent={
            <View style={styles.fieldGroup}>
              <Text style={styles.value}>
                Compare archived records with your current vault. Selected
                versions are added as new records.
              </Text>
              {readOnly && (
                <Text style={styles.label}>
                  Imports are unavailable while the vault is read-only.
                </Text>
              )}
              {notice}
              <Action
                label="Import selected as new"
                caption={
                  selected.length
                    ? `Import selected as new (${selected.length})`
                    : undefined
                }
                primary
                disabled={busy || readOnly || !selected.length}
                onPress={importSelected}
              />
            </View>
          }
          ListEmptyComponent={
            <Text style={styles.value}>
              This archive has no records to recover.
            </Text>
          }
          renderItem={({ item }) => (
            <View style={styles.field}>
              <Text style={styles.recordTitle}>{item.title}</Text>
              <Text style={styles.label}>
                {labels[item.status]}
                {selected.some(row => row.id === item.id) ? ' · Selected' : ''}
              </Text>
              <Action
                label={`Compare ${item.title}`}
                caption="Compare"
                disabled={busy}
                onPress={() => compare(item)}
              />
            </View>
          )}
        />
      ) : (
        <ScrollView
          contentContainerStyle={styles.content}
          keyboardShouldPersistTaps="handled"
        >
          {notice}
          {!!archives.length && (
            <>
              <Text style={styles.value}>
                Use the master password your vault had when the archive was
                saved.
              </Text>
              {archives.length > 1 &&
                archives.map(archive => (
                  <Action
                    key={archive.id}
                    label={`Archive from ${new Date(
                      archive.createdAt,
                    ).toLocaleString()}`}
                    primary={archiveId === archive.id}
                    disabled={busy}
                    onPress={() => {
                      setArchiveId(archive.id);
                      setPassword('');
                      setMessage('');
                    }}
                  />
                ))}
              <Text style={styles.label}>Archive master password</Text>
              <View style={styles.editorField}>
                <TextInput
                  accessibilityLabel="Archive master password"
                  secureTextEntry
                  autoComplete="off"
                  autoCapitalize="none"
                  autoCorrect={false}
                  editable={!busy}
                  value={password}
                  onChangeText={setPassword}
                  style={styles.editorInput}
                />
              </View>
              <Action
                label="Unlock archive"
                primary
                disabled={busy || !password}
                onPress={unlock}
              />
            </>
          )}
          {!archives.length && !message && (
            <Text style={styles.value}>
              {busy
                ? 'Checking for recovery archives…'
                : 'No recovery archives on this phone.'}
            </Text>
          )}
        </ScrollView>
      )}
    </View>
  );
}

function Version({
  name,
  fields,
  revealed,
}: {
  name: string;
  fields: Fields;
  revealed: boolean;
}) {
  return (
    <View style={styles.field}>
      <Text style={styles.recordTitle}>{name}</Text>
      <Text style={styles.value}>{fields.title}</Text>
      {revealed ? (
        [
          ['Username', fields.login],
          ['Password', fields.password],
          ['Website', fields.website],
          ['Notes', fields.notes],
          ['Tags', fields.tags.join(', ')],
        ].map(([label, value]) => (
          <View key={label}>
            <Text style={styles.label}>{label}</Text>
            <Text style={styles.value}>{value || '—'}</Text>
          </View>
        ))
      ) : (
        <Text style={styles.label}>Credentials and details hidden</Text>
      )}
    </View>
  );
}
