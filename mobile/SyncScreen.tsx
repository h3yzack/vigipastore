import React, { useEffect, useState, useRef, useCallback } from 'react';
import { AppState, BackHandler, ScrollView, Text, View } from 'react-native';
import vault from './specs/NativeVault';
import { Action, styles } from './RecordsScreen';

type Status = {
  pending: number;
  conflicts: string[];
  lastSuccess: number | null;
  recoveryRequired: boolean;
};
type Version = {
  head: string;
  fields: null | {
    title: string;
    modifiedAt: number;
    login: string;
    password: string;
    website: string;
    notes: string;
    tags: string[];
  };
};
const errors: Record<string, string> = {
  OFFLINE:
    'Could not reach your computer. Open and unlock VigiPastore on the same Wi-Fi network. Offline edits stay on this phone.',
  REVIEW:
    'Sync paused because the vault history could not be verified. Open VigiPastore on your computer and try again.',
  BUSY: 'Sync is busy. Try again shortly.',
};

export function useLanSync(
  enabled: boolean,
  onRemoved: (saved: boolean) => void,
) {
  const [status, setStatus] = useState<Status | null>(null);
  const [revision, setRevision] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const epoch = useRef(0);
  const running = useRef(false);
  const paused = useRef(false);
  const refresh = useCallback(async () => {
    const session = epoch.current;
    try {
      const next = JSON.parse(await vault.syncStatus()) as Status | null;
      if (epoch.current !== session || AppState.currentState !== 'active')
        return;
      setStatus(next);
      return next;
    } catch {
      if (epoch.current === session)
        setError('Could not read sync status. Try again.');
    }
  }, []);
  const start = useCallback(
    async (manual = false) => {
      if (
        !enabled ||
        running.current ||
        (paused.current && !manual) ||
        AppState.currentState !== 'active'
      )
        return;
      const session = epoch.current;
      running.current = true;
      setBusy(true);
      try {
        if (!(await refresh()) || session !== epoch.current) return;
        const result = await vault.syncNow();
        if (session !== epoch.current || AppState.currentState !== 'active')
          return;
        if (result === 'REMOVED' || result === 'REMOVAL_STORAGE_UNAVAILABLE') {
          setStatus(null);
          onRemoved(result === 'REMOVED');
          return;
        }
        paused.current = result === 'REVIEW';
        setError(result === 'OK' ? '' : errors[result] ?? errors.REVIEW);
        // A disconnected peer may already have sent durable changes.
        setRevision(n => n + 1);
        await refresh();
      } catch {
        if (session === epoch.current) {
          paused.current = true;
          setError(errors.REVIEW);
        }
      } finally {
        if (session === epoch.current) {
          running.current = false;
          setBusy(false);
        }
      }
    },
    [enabled, onRemoved, refresh],
  );
  useEffect(() => {
    if (!enabled) {
      paused.current = false;
      setStatus(null);
      setError('');
      setBusy(false);
      return;
    }
    const generation = ++epoch.current;
    start();
    const timer = setInterval(() => start(), 30000);
    return () => {
      clearInterval(timer);
      epoch.current = generation + 1;
      running.current = false;
    };
  }, [enabled, start]);
  return { status, busy, error, start, refresh, revision };
}

export function SyncScreen({
  sync,
  disconnected = false,
  removalPending = false,
  retryRemoval,
  rejoin,
  back,
  lock,
}: {
  sync: ReturnType<typeof useLanSync>;
  disconnected?: boolean;
  removalPending?: boolean;
  retryRemoval: () => void;
  rejoin?: () => void;
  back: () => void;
  lock: () => void;
}) {
  const [review, setReview] = useState<{
    id: string;
    versions: Version[];
  } | null>(null);
  const [chosen, setChosen] = useState<Version | null>(null);
  const [revealed, setRevealed] = useState('');
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);
  const mounted = useRef(true);
  const preparingRejoin = useRef(false);
  const live = () => mounted.current && AppState.currentState === 'active';
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  function close() {
    if (busy) return;
    if (!review) {
      back();
      return;
    }
    setChosen(null);
    setRevealed('');
    setReview(null);
    setMessage('');
  }
  useEffect(() => {
    const handle = BackHandler.addEventListener('hardwareBackPress', () => {
      close();
      return true;
    });
    return () => handle.remove();
  });
  async function load(id: string, changed = false) {
    setBusy(true);
    setChosen(null);
    setRevealed('');
    setMessage('');
    setReview(null);
    try {
      const versions = JSON.parse(await vault.syncConflict(id)) as Version[];
      if (!live()) return;
      if (versions.length < 2) throw new Error();
      setReview({ id, versions });
      if (changed)
        setMessage(
          'The versions changed. Review them again before confirming.',
        );
    } catch {
      if (live()) {
        setMessage(
          'This conflict is no longer available. Check the updated list.',
        );
        await sync.refresh();
      }
    } finally {
      if (live()) setBusy(false);
    }
  }
  async function confirm() {
    if (!review || !chosen || busy) return;
    setBusy(true);
    setRevealed('');
    try {
      const result = await vault.resolveConflict(
        review.id,
        JSON.stringify(review.versions.map(v => v.head)),
        chosen.head,
      );
      if (!live()) return;
      if (result === 'CHANGED') {
        await load(review.id, true);
        return;
      }
      if (result !== 'OK') throw new Error();
      setChosen(null);
      setReview(null);
      setMessage('Resolution saved on this phone.');
      await sync.refresh();
    } catch {
      if (live())
        setMessage(
          'Could not save the resolution. Review the versions and try again.',
        );
    } finally {
      if (live()) setBusy(false);
    }
  }
  async function prepareRejoin() {
    if (!rejoin || preparingRejoin.current) return;
    preparingRejoin.current = true;
    setBusy(true);
    setMessage('');
    try {
      const result = await vault.beginRejoin();
      if (live() && result === 'READY') {
        rejoin();
      } else if (live()) {
        throw new Error();
      }
    } catch (error) {
      if (!live()) return;
      const code = (error as { code?: string })?.code;
      const problem =
        code === 'REJOIN_VERIFY_FAILED'
          ? 'Could not verify the saved offline changes.'
          : code === 'REJOIN_STORAGE_FAILED'
          ? 'Could not save the offline changes on this phone.'
          : 'Could not prepare to rejoin.';
      setMessage(`${problem} Your local vault is still available. Try again.`);
    } finally {
      preparingRejoin.current = false;
      if (live()) setBusy(false);
    }
  }
  const status = sync.status!;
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
          {review ? 'Review conflict' : 'Wi-Fi sync'}
        </Text>
        <Action label="Lock vault" icon="lock" iconOnly onPress={lock} />
      </View>
      <ScrollView contentContainerStyle={styles.content}>
        {!!message && (
          <Text accessibilityLiveRegion="polite" style={styles.notice}>
            {message}
          </Text>
        )}
        {removalPending ? (
          <View style={styles.field}>
            <Text accessibilityRole="header" style={styles.recordTitle}>
              Sync paused
            </Text>
            <Text accessibilityLiveRegion="polite" style={styles.value}>
              This phone could not save the removal yet. Your local vault is
              available to view.
            </Text>
            <Action label="Retry saving removal" onPress={retryRemoval} />
          </View>
        ) : disconnected ? (
          <View style={styles.field}>
            <Text accessibilityRole="header" style={styles.recordTitle}>
              Sync disconnected
            </Text>
            <Text style={styles.value}>
              Your local vault is available to view, including offline edits.
            </Text>
            {rejoin && (
              <Action
                label={busy ? 'Preparing to rejoin…' : 'Rejoin vault'}
                primary
                disabled={busy}
                onPress={prepareRejoin}
              />
            )}
          </View>
        ) : review ? (
          <>
            <Text style={styles.value}>
              These changes were made independently. Choose which version to
              keep on all devices.
            </Text>
            {review.versions.map(({ head, fields }, i) => (
              <View key={head} style={styles.field}>
                <Text style={styles.label}>
                  Version {i + 1}
                  {fields?.modifiedAt
                    ? ` · Edited ${new Date(
                        fields.modifiedAt,
                      ).toLocaleString()}`
                    : ''}
                </Text>
                <Text style={styles.recordTitle}>
                  {fields?.title ?? 'Record deleted'}
                </Text>
                {fields && (
                  <>
                    {revealed === head ? (
                      <>
                        {[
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
                        ))}
                      </>
                    ) : (
                      <Text style={styles.label}>
                        Credentials and details hidden
                      </Text>
                    )}
                    <Action
                      label={`${
                        revealed === head ? 'Hide' : 'Reveal'
                      } version ${i + 1}`}
                      onPress={() => setRevealed(revealed === head ? '' : head)}
                    />
                  </>
                )}
                {chosen?.head === head ? (
                  <>
                    <Text style={styles.value}>
                      {fields
                        ? 'Replace the other versions with this one?'
                        : 'Delete this record on all devices?'}
                    </Text>
                    <Action
                      danger={!fields}
                      primary={!!fields}
                      disabled={busy}
                      label={fields ? 'Confirm version' : 'Confirm deletion'}
                      onPress={confirm}
                    />
                    <Action
                      label="Cancel"
                      disabled={busy}
                      onPress={() => setChosen(null)}
                    />
                  </>
                ) : (
                  <Action
                    disabled={busy}
                    label={fields ? `Keep version ${i + 1}` : 'Keep deletion'}
                    onPress={() => {
                      setChosen({ head, fields });
                      setRevealed('');
                    }}
                  />
                )}
              </View>
            ))}
          </>
        ) : (
          <>
            <View style={styles.field}>
              <Text style={styles.recordTitle}>Your computer</Text>
              <Text style={styles.value}>
                Pending local changes: {status.pending}
              </Text>
              <Text style={styles.value}>
                Conflicts: {status.conflicts.length}
              </Text>
              <Text style={styles.label}>
                Last successful sync:{' '}
                {status.lastSuccess
                  ? new Date(status.lastSuccess).toLocaleString()
                  : 'Never'}
              </Text>
            </View>
            {!!sync.error && (
              <Text accessibilityLiveRegion="polite" style={styles.error}>
                {sync.error}
              </Text>
            )}
            {status.recoveryRequired && (
              <Text accessibilityLiveRegion="polite" style={styles.notice}>
                Some changes need recovery. They are saved on this device.
              </Text>
            )}
            <Action
              label="Sync now"
              primary
              caption={sync.busy ? 'Syncing…' : 'Sync now'}
              disabled={busy || sync.busy}
              onPress={() => sync.start(true)}
            />
            <Text style={styles.label}>
              Sync runs every 30 seconds while the vault is unlocked and the app
              is open.
            </Text>
            {status.conflicts.map((id, i) => (
              <Action
                key={id}
                label={`Review conflict ${i + 1}`}
                disabled={busy}
                onPress={() => load(id)}
              />
            ))}
          </>
        )}
      </ScrollView>
    </View>
  );
}
