import React, { useEffect, useRef, useState } from 'react';
import {
  Modal,
  AppState,
  BackHandler,
  FlatList,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  View,
} from 'react-native';
import vault from './specs/NativeVault';
import RecordIcon, { type IconName, VaultShield } from './RecordIcon';

type Summary = { id: string; title: string; login: string };
type Fields = Omit<Summary, 'id'> & {
  password: string;
  website: string;
  notes: string;
  tags: string[];
};
type Details = Fields & { id: string; createdAt: number; modifiedAt: number };
const empty: Fields = {
  title: '',
  login: '',
  password: '',
  website: '',
  notes: '',
  tags: [],
};
const fields = [
  ['title', 'Title'],
  ['login', 'Username'],
  ['password', 'Password'],
  ['website', 'Website'],
  ['notes', 'Notes'],
] as const;

export function Action({
  label,
  onPress,
  primary = false,
  danger = false,
  disabled = false,
  icon,
  iconOnly = false,
  compact = false,
  stretch = false,
  caption,
}: {
  label: string;
  onPress: () => void;
  primary?: boolean;
  danger?: boolean;
  disabled?: boolean;
  icon?: IconName;
  iconOnly?: boolean;
  compact?: boolean;
  stretch?: boolean;
  caption?: string;
}) {
  return (
    <Pressable
      accessibilityRole="button"
      accessibilityLabel={label}
      accessibilityState={{ disabled }}
      disabled={disabled}
      onPress={onPress}
      style={[
        styles.action,
        primary && styles.primary,
        danger && styles.danger,
        compact && styles.compact,
        iconOnly && styles.iconOnly,
        stretch && styles.stretch,
        disabled && styles.disabled,
      ]}
    >
      {icon && (
        <RecordIcon
          name={icon}
          color={primary || danger ? '#fff' : undefined}
        />
      )}
      {!iconOnly && (
        <Text
          style={primary || danger ? styles.primaryText : styles.actionText}
        >
          {caption ?? label}
        </Text>
      )}
    </Pressable>
  );
}

function EditRecord({
  initial,
  busy,
  cancel,
  save,
}: {
  initial: Fields;
  busy: boolean;
  cancel: () => void;
  save: (draft: Fields) => void;
}) {
  const [draft, setDraft] = useState<Fields>(initial);
  const [tag, setTag] = useState('');
  const [revealed, setRevealed] = useState(false);
  const withTag = () => (tag.trim() ? [...draft.tags, tag.trim()] : draft.tags);
  return (
    <ScrollView
      contentContainerStyle={styles.content}
      keyboardShouldPersistTaps="handled"
    >
      {fields.map(([key, label]) => (
        <View key={key} style={styles.fieldGroup}>
          <Text style={styles.label}>
            {label}
            {key === 'title' ? ' *' : ''}
          </Text>
          <View style={styles.editorField}>
            <TextInput
              accessibilityLabel={label}
              value={draft[key]}
              editable={!busy}
              onChangeText={value =>
                setDraft(current => ({ ...current, [key]: value }))
              }
              secureTextEntry={key === 'password' && !revealed}
              multiline={key === 'notes'}
              autoCapitalize={
                key === 'title' || key === 'notes' ? 'sentences' : 'none'
              }
              autoComplete="off"
              autoCorrect={false}
              style={[styles.editorInput, key === 'notes' && styles.notesInput]}
            />
            {key === 'password' && (
              <Action
                icon={revealed ? 'hide' : 'reveal'}
                iconOnly
                label={revealed ? 'Hide password' : 'Reveal password'}
                onPress={() => setRevealed(value => !value)}
              />
            )}
          </View>
        </View>
      ))}
      <View style={styles.fieldGroup}>
        <Text style={styles.label}>Tags</Text>
        <View style={styles.tagEditor}>
          <View style={styles.row}>
            {draft.tags.map((item, index) => (
              <Pressable
                key={index}
                accessibilityRole="button"
                accessibilityLabel={`Remove ${item}`}
                disabled={busy}
                style={styles.tagChip}
                onPress={() =>
                  setDraft({
                    ...draft,
                    tags: draft.tags.filter((_, i) => i !== index),
                  })
                }
              >
                <Text style={styles.tagText}>{item}</Text>
                <RecordIcon name="close" size={16} />
              </Pressable>
            ))}
          </View>
          <View style={styles.inline}>
            <TextInput
              accessibilityLabel="New tag"
              placeholder="New tag"
              placeholderTextColor="#60645e"
              value={tag}
              onChangeText={setTag}
              editable={!busy}
              autoComplete="off"
              style={styles.editorInput}
            />
            <Action
              label="Add tag"
              icon="plus"
              iconOnly
              disabled={busy || !tag.trim()}
              onPress={() => {
                setDraft({ ...draft, tags: withTag() });
                setTag('');
              }}
            />
          </View>
        </View>
      </View>
      <View style={styles.buttonPair}>
        <Action label="Cancel" stretch disabled={busy} onPress={cancel} />
        <Action
          label="Save record"
          stretch
          primary
          disabled={busy || !draft.title.trim()}
          onPress={() => save({ ...draft, tags: withTag() })}
        />
      </View>
    </ScrollView>
  );
}

function RecordDetails({
  record,
  busy,
  copy,
}: {
  record: Details;
  busy: boolean;
  copy: (password: boolean) => void;
}) {
  const [revealed, setRevealed] = useState(false);
  return (
    <ScrollView contentContainerStyle={styles.content}>
      <View style={[styles.field, styles.inline]}>
        <View style={styles.flex}>
          <Text style={styles.label}>Username</Text>
          <Text style={styles.value}>{record.login || '—'}</Text>
        </View>
        <Action
          label="Copy username"
          caption="Copy"
          icon="copy"
          compact
          disabled={busy || !record.login}
          onPress={() => copy(false)}
        />
      </View>
      <View style={[styles.field, styles.inline]}>
        <View style={styles.flex}>
          <Text style={styles.label}>Password</Text>
          <Text style={styles.value}>
            {record.password
              ? revealed
                ? record.password
                : '••••••••••••'
              : '—'}
          </Text>
        </View>
        <Action
          label={revealed ? 'Hide password' : 'Reveal password'}
          caption={revealed ? 'Hide' : 'Reveal'}
          icon={revealed ? 'hide' : 'reveal'}
          compact
          disabled={!record.password}
          onPress={() => setRevealed(!revealed)}
        />
        <Action
          label="Copy password"
          caption="Copy"
          icon="copy"
          compact
          disabled={busy || !record.password}
          onPress={() => {
            setRevealed(false);
            copy(true);
          }}
        />
      </View>
      <View style={styles.field}>
        <Text style={styles.label}>Website</Text>
        <Text style={[styles.value, styles.website]}>
          {record.website || '—'}
        </Text>
      </View>
      <View style={styles.field}>
        <Text style={styles.label}>Notes</Text>
        <Text style={styles.value}>{record.notes || '—'}</Text>
      </View>
      <View style={styles.field}>
        <Text style={styles.label}>Tags</Text>
        <View style={styles.row}>
          {record.tags.map((tag, index) => (
            <View key={index} style={styles.tagChip}>
              <Text style={styles.tagText}>{tag}</Text>
            </View>
          ))}
          {record.tags.length === 0 && <Text style={styles.value}>—</Text>}
        </View>
      </View>
      <View style={styles.field}>
        {(
          [
            ['Created', record.createdAt],
            ['Last modified', record.modifiedAt],
          ] as const
        ).map(([label, value]) => (
          <View style={styles.date} key={label}>
            <Text style={styles.label}>{label}</Text>
            <Text style={styles.dateValue}>
              {new Date(value).toLocaleString()}
            </Text>
          </View>
        ))}
      </View>
    </ScrollView>
  );
}

function readableError(error: unknown) {
  const code = (error as { code?: string } | null)?.code;
  switch (code) {
    case 'LOCKED':
    case 'INTERRUPTED':
      return 'The vault was locked. Unlock it and try again.';
    case 'NOT_FOUND':
      return 'This record is no longer available.';
    case 'LIMIT_EXCEEDED':
      return 'The record or search exceeds the supported size.';
    case 'INVALID_INPUT':
      return 'Check the record fields and try again.';
    case 'CLIPBOARD_UNAVAILABLE':
      return 'Android did not allow clipboard access.';
    default:
      return 'The operation could not be completed. Try again.';
  }
}

export default function RecordsScreen({
  lock,
  openBackup,
  openSync,
  openRecovery,
  syncRevision,
  conflictCount,
  readOnly = false,
  disconnected = false,
  refreshWriteAccess,
}: {
  lock: () => void;
  openSync?: () => void;
  openRecovery?: () => void;
  syncRevision?: number;
  conflictCount?: number;
  openBackup?: () => void;
  readOnly?: boolean;
  disconnected?: boolean;
  refreshWriteAccess?: () => Promise<void>;
}) {
  const [rows, setRows] = useState<Summary[]>([]);
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState<Details | null>(null);
  const [editing, setEditing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);
  const [revision, setRevision] = useState(0);
  const [notice, setNotice] = useState('');
  const [error, setError] = useState('');
  const mounted = useRef(true);
  const inFlight = useRef(false);
  const [confirming, setConfirming] = useState(false);
  const [menu, setMenu] = useState(false);
  const [headerHeight, setHeaderHeight] = useState(64);
  const onList = !selected && !editing;
  const vaultMenu = !!openBackup && onList;
  const active = () => mounted.current && AppState.currentState === 'active';

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  useEffect(() => {
    if (readOnly) {
      setEditing(false);
      setConfirming(false);
      setMenu(false);
    }
  }, [readOnly]);

  useEffect(() => {
    if (!onList || busy) return;
    let current = true;
    setLoading(true);
    let timer: ReturnType<typeof setTimeout>;
    async function search() {
      try {
        const result = await vault.listRecords(query);
        if (current && active()) {
          setRows(JSON.parse(result) as Summary[]);
          setLoading(false);
        }
      } catch (problem) {
        if (!current || !active()) return;
        if ((problem as { code?: string } | null)?.code === 'BUSY') {
          timer = setTimeout(search, 300);
        } else {
          setError(readableError(problem));
          setLoading(false);
        }
      }
    }
    timer = setTimeout(search, 180);
    return () => {
      current = false;
      clearTimeout(timer);
    };
  }, [query, revision, syncRevision, onList, busy]);

  useEffect(() => {
    const listener = BackHandler.addEventListener('hardwareBackPress', () => {
      if (menu) {
        setMenu(false);
        return true;
      }
      if (inFlight.current) return true;
      if (editing) {
        setEditing(false);
        setError('');
        return true;
      }
      if (selected) {
        setSelected(null);
        setError('');
        return true;
      }
      return false;
    });
    return () => listener.remove();
  }, [editing, menu, selected]);

  async function run(operation: () => Promise<void>, changesRecords = false) {
    if (inFlight.current || !active()) return;
    inFlight.current = true;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await operation();
    } catch (problem) {
      if (active()) setError(readableError(problem));
    } finally {
      // A committed edit can make the session read-only if its protected
      // checkpoint could not be written. Keep the successful edit feedback.
      if (changesRecords && active())
        await refreshWriteAccess?.().catch(() => {});
      inFlight.current = false;
      if (active()) setBusy(false);
    }
  }

  function open(row: Summary) {
    run(async () => {
      const result = await vault.readRecord(row.id);
      if (active()) setSelected(JSON.parse(result) as Details);
    });
  }

  function save(draft: Fields) {
    if (readOnly) return;
    run(async () => {
      const payload: Fields = {
        title: draft.title,
        login: draft.login,
        password: draft.password,
        website: draft.website,
        notes: draft.notes,
        tags: draft.tags,
      };
      const id = await vault.saveRecord(
        selected?.id ?? '',
        JSON.stringify(payload),
      );
      if (!active()) return;
      setSelected(null);
      setEditing(false);
      setRevision(value => value + 1);
      setNotice('Record saved.');
      const result = await vault.readRecord(id);
      if (active()) setSelected(JSON.parse(result) as Details);
    }, true);
  }

  function remove() {
    if (readOnly || !selected) return;
    const id = selected.id;
    setConfirming(false);
    run(async () => {
      await vault.deleteRecord(id);
      if (active()) {
        setSelected(null);
        setRevision(value => value + 1);
        setNotice('Record deleted.');
      }
    }, true);
  }

  return (
    <View style={styles.screen}>
      <View
        style={styles.header}
        onLayout={event => setHeaderHeight(event.nativeEvent.layout.height)}
      >
        {onList ? (
          <VaultShield />
        ) : (
          <Action
            label="Back"
            icon="back"
            iconOnly
            disabled={busy}
            onPress={() => {
              setMenu(false);
              if (editing) setEditing(false);
              else setSelected(null);
              setError('');
            }}
          />
        )}
        <Text
          accessibilityRole="header"
          style={[styles.title, onList && styles.brand]}
          numberOfLines={2}
        >
          {editing
            ? selected
              ? 'Edit record'
              : 'New record'
            : selected?.title ?? 'VigiPastore'}
        </Text>
        {!!selected && !editing && !readOnly && (
          <>
            <Action
              label="Edit"
              icon="edit"
              iconOnly
              disabled={busy}
              onPress={() => {
                setMenu(false);
                setEditing(true);
                setNotice('');
                setError('');
              }}
            />
            <Action
              label="Record actions"
              icon="more"
              iconOnly
              disabled={busy}
              onPress={() => setMenu(value => !value)}
            />
          </>
        )}
        {onList && (
          <Action label="Lock vault" icon="lock" iconOnly onPress={lock} />
        )}
        {vaultMenu && (
          <Action
            label="Vault actions"
            icon="more"
            iconOnly
            onPress={() => setMenu(value => !value)}
          />
        )}
      </View>
      {menu && (vaultMenu || (selected && !editing && !readOnly)) && (
        <View style={styles.menuOverlay} pointerEvents="box-none">
          <Pressable
            accessibilityRole="button"
            accessibilityLabel={
              vaultMenu ? 'Dismiss vault actions' : 'Dismiss record actions'
            }
            onPress={() => setMenu(false)}
            style={StyleSheet.absoluteFill}
          />
          <View style={[styles.menu, { top: headerHeight }]}>
            {vaultMenu ? (
              <>
                {openSync && (
                  <Action
                    label="Wi-Fi sync"
                    onPress={() => {
                      setMenu(false);
                      openSync();
                    }}
                  />
                )}
                <Action
                  label="Backup & restore"
                  onPress={() => {
                    setMenu(false);
                    openBackup?.();
                  }}
                />
                {openRecovery && (
                  <Action
                    label="Recovery"
                    onPress={() => {
                      setMenu(false);
                      openRecovery();
                    }}
                  />
                )}
              </>
            ) : (
              <Action
                label="Delete record"
                onPress={() => {
                  setMenu(false);
                  setConfirming(true);
                }}
              />
            )}
          </View>
        </View>
      )}
      {onList && !!conflictCount && openSync && (
        <Action
          label="Review sync conflicts"
          caption={`Review sync conflicts (${conflictCount})`}
          onPress={openSync}
        />
      )}
      {readOnly && (
        <Text accessibilityLiveRegion="polite" style={styles.notice}>
          {disconnected
            ? 'This local vault is read-only.'
            : 'Offline edits are unavailable. Lock and unlock the vault to retry.'}
        </Text>
      )}
      {!!error && (
        <Text accessibilityLiveRegion="polite" style={styles.error}>
          {error}
        </Text>
      )}
      {!!notice && (
        <Text accessibilityLiveRegion="polite" style={styles.notice}>
          {notice}
        </Text>
      )}
      {editing ? (
        <EditRecord
          initial={selected ?? empty}
          busy={busy}
          save={save}
          cancel={() => {
            setEditing(false);
            setError('');
          }}
        />
      ) : selected ? (
        <>
          {confirming && (
            <Modal transparent onRequestClose={() => setConfirming(false)}>
              <View style={styles.overlay}>
                <View accessibilityViewIsModal style={styles.dialog}>
                  <Text accessibilityRole="header" style={styles.recordTitle}>
                    Delete record?
                  </Text>
                  <Text style={styles.value}>
                    Delete {selected.title} from this vault?
                  </Text>
                  <View style={styles.buttonPair}>
                    <Action
                      label="Cancel"
                      stretch
                      onPress={() => setConfirming(false)}
                    />
                    <Action
                      label="Delete record"
                      onPress={remove}
                      danger
                      stretch
                    />
                  </View>
                </View>
              </View>
            </Modal>
          )}
          <RecordDetails
            record={selected}
            busy={busy}
            copy={password => {
              run(async () => {
                await vault.copyCredential(selected.id, password);
                if (active())
                  setNotice(password ? 'Password copied.' : 'Username copied.');
              });
            }}
          />
        </>
      ) : (
        <>
          <Text style={styles.listTitle} accessibilityRole="header">
            All records
          </Text>
          <View style={styles.search}>
            <RecordIcon name="search" />
            <TextInput
              accessibilityLabel="Search records"
              placeholder="Search records"
              value={query}
              onChangeText={value => {
                setRows([]);
                setQuery(value);
                setError('');
              }}
              autoCorrect={false}
              autoComplete="off"
              maxLength={256}
              placeholderTextColor="#60645e"
              style={styles.editorInput}
            />
          </View>
          <FlatList
            data={rows}
            keyExtractor={row => row.id}
            keyboardShouldPersistTaps="handled"
            contentContainerStyle={styles.content}
            ListEmptyComponent={
              <Text style={styles.value}>
                {loading
                  ? 'Loading records…'
                  : query
                  ? 'No matching records.'
                  : 'Your vault is empty.'}
              </Text>
            }
            renderItem={({ item }) => (
              <Pressable
                accessibilityRole="button"
                disabled={busy}
                onPress={() => open(item)}
                style={styles.record}
              >
                <RecordIcon name="key" />
                <View style={styles.flex}>
                  <Text style={styles.recordTitle} numberOfLines={1}>
                    {item.title}
                  </Text>
                  {!!item.login && (
                    <Text style={styles.label} numberOfLines={1}>
                      {item.login}
                    </Text>
                  )}
                </View>
                <RecordIcon name="next" size={18} />
              </Pressable>
            )}
          />
          {!readOnly && (
            <View style={styles.footer}>
              <Action
                label="New record"
                icon="plus"
                primary
                disabled={busy}
                onPress={() => {
                  setEditing(true);
                  setError('');
                }}
              />
            </View>
          )}
        </>
      )}
    </View>
  );
}

export const styles = StyleSheet.create({
  screen: { flex: 1, backgroundColor: '#faf8f3' },
  header: {
    flexDirection: 'row',
    alignItems: 'center',
    paddingHorizontal: 16,
    minHeight: 64,
    gap: 4,
  },
  title: { flex: 1, fontSize: 22, fontWeight: '700', color: '#17241a' },
  brand: { color: '#245033', marginLeft: 8 },
  listTitle: {
    fontSize: 28,
    fontWeight: '700',
    color: '#17241a',
    marginHorizontal: 16,
    marginBottom: 14,
  },
  content: { padding: 16, gap: 10 },
  row: { flexDirection: 'row', flexWrap: 'wrap', gap: 6 },
  inline: { flexDirection: 'row', alignItems: 'center' },
  flex: { flex: 1, minWidth: 0 },
  footer: { padding: 16 },
  editorField: {
    flexDirection: 'row',
    alignItems: 'center',
    borderWidth: 1,
    borderColor: '#898a81',
    borderRadius: 10,
  },
  editorInput: {
    flex: 1,
    color: '#17241a',
    paddingHorizontal: 12,
    minHeight: 48,
  },
  notesInput: { minHeight: 80, textAlignVertical: 'top', paddingTop: 12 },
  search: {
    flexDirection: 'row',
    alignItems: 'center',
    marginHorizontal: 16,
    paddingLeft: 14,
    backgroundColor: '#eeebe4',
    borderRadius: 28,
  },
  fieldGroup: { gap: 4 },
  field: { backgroundColor: '#f2efe8', borderRadius: 13, padding: 12, gap: 5 },
  record: {
    flexDirection: 'row',
    alignItems: 'center',
    minHeight: 68,
    backgroundColor: '#eeefe6',
    borderRadius: 12,
    padding: 14,
    gap: 14,
  },
  recordTitle: { color: '#17241a', fontSize: 17, fontWeight: '700' },
  label: { color: '#394239', fontSize: 13 },
  value: { color: '#17241a', fontSize: 16 },
  website: { color: '#245033' },
  date: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    justifyContent: 'space-between',
    gap: 4,
  },
  dateValue: { color: '#17241a', fontSize: 13 },
  tagEditor: {
    padding: 8,
    borderRadius: 10,
    borderWidth: 1,
    borderColor: '#898a81',
  },
  tagChip: {
    minHeight: 32,
    flexDirection: 'row',
    alignItems: 'center',
    gap: 5,
    backgroundColor: '#e1ebd9',
    borderRadius: 20,
    paddingHorizontal: 10,
  },
  tagText: { color: '#245033', fontSize: 14 },
  menuOverlay: { ...StyleSheet.absoluteFill, zIndex: 2 },
  menu: {
    position: 'absolute',
    right: 16,
    minWidth: 164,
    elevation: 8,
    shadowColor: '#17241a',
    shadowOffset: { width: 0, height: 3 },
    shadowOpacity: 0.2,
    shadowRadius: 8,
    padding: 6,
    gap: 4,
    backgroundColor: '#f2efe8',
    borderRadius: 12,
  },
  buttonPair: { flexDirection: 'row', gap: 10, marginTop: 8 },
  stretch: { flex: 1 },
  action: {
    minHeight: 48,
    paddingHorizontal: 12,
    paddingVertical: 7,
    justifyContent: 'center',
    alignItems: 'center',
    flexDirection: 'row',
    gap: 6,
    borderRadius: 12,
    backgroundColor: '#e7ede1',
  },
  compact: {
    paddingHorizontal: 6,
    backgroundColor: 'transparent',
    flexDirection: 'column',
    gap: 2,
  },
  iconOnly: { width: 48, paddingHorizontal: 0, backgroundColor: 'transparent' },
  actionText: { fontWeight: '600', color: '#245033', textAlign: 'center' },
  primary: { backgroundColor: '#245033' },
  danger: { backgroundColor: '#ab2929' },
  overlay: {
    flex: 1,
    backgroundColor: '#0007',
    justifyContent: 'center',
    padding: 24,
  },
  dialog: {
    padding: 20,
    gap: 14,
    backgroundColor: '#faf8f3',
    borderRadius: 20,
  },
  primaryText: { fontWeight: '700', color: '#fff', textAlign: 'center' },
  disabled: { opacity: 0.55 },
  error: { color: '#922a24', marginHorizontal: 16, marginBottom: 8 },
  notice: { color: '#245033', marginHorizontal: 16, marginBottom: 8 },
});
