import React from 'react';
import { AppState, type AppStateStatus } from 'react-native';
import ReactTestRenderer, { act } from 'react-test-renderer';
import App from '../App';
import PairingScreen from '../PairingScreen';
import vault from '../specs/NativeVault';

jest.mock('react-native-safe-area-context', () => {
  const { View } = require('react-native');
  return { SafeAreaProvider: View, SafeAreaView: View };
});

jest.mock('../specs/NativeVault', () => ({
  status: jest.fn().mockResolvedValue('MISSING'),
  chooseBackup: jest.fn(),
  restoreBackup: jest.fn(),
  clearBackupSelection: jest.fn(),
  pairingStatus: jest.fn().mockResolvedValue('{"stage":"idle"}'),
  cancelPairing: jest.fn(),
  discardPendingPairing: jest.fn(),
  cancelFirstTransfer: jest.fn().mockResolvedValue(true),
  beginRejoin: jest.fn(),
  hasRecoveryArchive: jest.fn().mockResolvedValue(false),
  listRecoveryArchives: jest
    .fn()
    .mockResolvedValue('[{"id":"archive-a","createdAt":1700000000000}]'),
  closeRecoveryArchive: jest.fn(),
  removalNotice: jest.fn().mockResolvedValue(false),
  syncStatus: jest.fn().mockResolvedValue('null'),
  scanPairingInvitation: jest.fn(),
  downloadFirstVault: jest.fn(),
  installFirstVault: jest.fn(),
  listRecords: jest.fn().mockResolvedValue('[]'),
  unlock: jest.fn(),
}));

test('offers creation when the native vault is missing', async () => {
  const previous = AppState.currentState;
  AppState.currentState = 'active';
  let renderer: ReactTestRenderer.ReactTestRenderer | undefined;
  try {
    await act(async () => {
      renderer = ReactTestRenderer.create(<App />);
    });
    expect(vault.status).toHaveBeenCalled();
    expect(
      renderer?.root.findAllByProps({ accessibilityLabel: 'Create vault' })
        .length,
    ).toBeGreaterThan(0);
  } finally {
    await act(async () => renderer?.unmount());
    AppState.currentState = previous;
  }
});

test('first-run backup restore shows the selected file and returns to unlock', async () => {
  const previous = AppState.currentState;
  AppState.currentState = 'active';
  jest.mocked(vault.chooseBackup).mockResolvedValue('Example.vpgbackup');
  jest.mocked(vault.restoreBackup).mockResolvedValue('LOCKED');
  let renderer: ReactTestRenderer.ReactTestRenderer | undefined;
  try {
    await act(async () => {
      renderer = ReactTestRenderer.create(<App />);
    });
    const press = async (name: string) => {
      const node = renderer!.root.findAll(
        candidate =>
          candidate.props.accessibilityRole === 'button' &&
          (candidate.props.accessibilityLabel === name ||
            candidate.findAllByProps({ children: name }).length > 0),
      )[0];
      expect(node).toBeDefined();
      await act(async () => node.props.onPress());
    };
    await press('Restore vault from backup');
    await press('Choose backup file');
    expect(
      renderer!.root.findAllByProps({ children: 'Example.vpgbackup' }).length,
    ).toBeGreaterThan(0);
    const input = renderer!.root.findAllByProps({
      accessibilityLabel: 'Backup master password',
    })[0];
    await act(async () => input.props.onChangeText('test-only'));
    await press('Restore vault');
    expect(vault.restoreBackup).toHaveBeenCalledWith('test-only');
    expect(
      renderer!.root.findAllByProps({ children: 'Unlock your vault' }).length,
    ).toBeGreaterThan(0);
  } finally {
    await act(async () => renderer?.unmount());
    AppState.currentState = previous;
  }
});

test('first-run pairing opens the Android invitation screen without a vault', async () => {
  const previous = AppState.currentState;
  AppState.currentState = 'active';
  let renderer: ReactTestRenderer.ReactTestRenderer | undefined;
  try {
    await act(async () => {
      renderer = ReactTestRenderer.create(<App />);
    });
    const pair = renderer!.root.findAll(
      node =>
        node.props.accessibilityRole === 'button' &&
        node.findAllByProps({ children: 'Pair with a Device' }).length > 0,
    )[0];
    expect(pair).toBeDefined();
    await act(async () => pair.props.onPress());
    expect(vault.pairingStatus).toHaveBeenCalled();
    expect(
      renderer!.root.findAllByProps({ children: 'Scan pairing QR' }).length,
    ).toBeGreaterThan(0);
  } finally {
    await act(async () => renderer?.unmount());
    AppState.currentState = previous;
  }
});

test('an unfinished scan without a saved pairing offers a new invitation', async () => {
  const previous = AppState.currentState;
  AppState.currentState = 'active';
  jest.useFakeTimers();
  jest
    .mocked(vault.pairingStatus)
    .mockResolvedValueOnce('{"stage":"idle"}')
    .mockResolvedValueOnce('{"stage":"failed"}');
  jest.mocked(vault.scanPairingInvitation).mockResolvedValueOnce('INCOMPLETE');
  let renderer: ReactTestRenderer.ReactTestRenderer | undefined;
  try {
    await act(async () => {
      renderer = ReactTestRenderer.create(
        <PairingScreen back={jest.fn()} installed={jest.fn()} />,
      );
    });
    const scan = renderer!.root.findAll(
      node =>
        node.props.accessibilityRole === 'button' &&
        node.findAllByProps({ children: 'Scan pairing QR' }).length > 0,
    )[0];
    await act(async () => scan.props.onPress());
    await act(async () => jest.advanceTimersByTime(400));
    expect(
      renderer!.root.findAllByProps({
        children:
          'Pairing could not be completed. Keep the other device unlocked and scan a new invitation.',
      }).length,
    ).toBeGreaterThan(0);
    expect(
      renderer!.root.findAllByProps({ children: 'Check connection' }),
    ).toHaveLength(0);
  } finally {
    await act(async () => renderer?.unmount());
    jest.useRealTimers();
    AppState.currentState = previous;
  }
});

test('a paired phone downloads automatically before asking for the local password', async () => {
  const previous = AppState.currentState;
  AppState.currentState = 'active';
  jest.useFakeTimers();
  jest
    .mocked(vault.pairingStatus)
    .mockResolvedValueOnce('{"stage":"paired"}')
    .mockResolvedValueOnce('{"stage":"transferReady"}');
  jest.mocked(vault.downloadFirstVault).mockResolvedValueOnce('READY');
  jest.mocked(vault.installFirstVault).mockResolvedValueOnce('INSTALLED');
  const installed = jest.fn();
  let renderer: ReactTestRenderer.ReactTestRenderer | undefined;
  try {
    await act(async () => {
      renderer = ReactTestRenderer.create(
        <PairingScreen back={jest.fn()} installed={installed} />,
      );
    });
    expect(vault.downloadFirstVault).toHaveBeenCalledTimes(1);
    expect(
      renderer!.root.findAllByProps({ accessibilityLabel: 'Master password' }),
    ).toHaveLength(0);
    await act(async () => jest.advanceTimersByTime(400));
    const password = renderer!.root.findByProps({
      accessibilityLabel: 'Master password',
    });
    await act(async () => password.props.onChangeText('test-only'));
    const importButton = renderer!.root.findAll(
      node =>
        node.props.accessibilityRole === 'button' &&
        node.findAllByProps({ children: 'Import vault' }).length > 0,
    )[0];
    await act(async () => importButton.props.onPress());
    expect(vault.installFirstVault).toHaveBeenCalledWith('test-only');
    expect(installed).toHaveBeenCalledTimes(1);
  } finally {
    await act(async () => renderer?.unmount());
    jest.useRealTimers();
    AppState.currentState = previous;
  }
});

test('a paired phone checks again automatically while the Mac prepares its vault', async () => {
  const previous = AppState.currentState;
  AppState.currentState = 'active';
  jest.useFakeTimers();
  jest.mocked(vault.downloadFirstVault).mockClear();
  jest.mocked(vault.downloadFirstVault).mockResolvedValueOnce('READY');
  jest
    .mocked(vault.pairingStatus)
    .mockResolvedValue('{"stage":"transferWaiting"}');
  let renderer: ReactTestRenderer.ReactTestRenderer | undefined;
  try {
    await act(async () => {
      renderer = ReactTestRenderer.create(
        <PairingScreen back={jest.fn()} installed={jest.fn()} />,
      );
    });
    expect(vault.downloadFirstVault).not.toHaveBeenCalled();
    await act(async () => jest.advanceTimersByTime(25_000));
    expect(vault.downloadFirstVault).toHaveBeenCalledTimes(1);
  } finally {
    await act(async () => renderer?.unmount());
    jest.mocked(vault.pairingStatus).mockResolvedValue('{"stage":"idle"}');
    jest.useRealTimers();
    AppState.currentState = previous;
  }
});

test.each([
  ['UNLOCKED', true],
  ['UNLOCKED_READ_ONLY', false],
] as const)(
  'first import opens records after one password entry (%s)',
  async (status, editable) => {
    const previous = AppState.currentState;
    AppState.currentState = 'active';
    jest.mocked(vault.status).mockResolvedValueOnce('MISSING');
    jest
      .mocked(vault.pairingStatus)
      .mockResolvedValueOnce('{"stage":"transferReady"}');
    jest.mocked(vault.installFirstVault).mockImplementationOnce(async () => {
      jest.mocked(vault.status).mockResolvedValueOnce(status);
      return 'INSTALLED';
    });
    let renderer: ReactTestRenderer.ReactTestRenderer | undefined;
    try {
      await act(async () => {
        renderer = ReactTestRenderer.create(<App />);
      });
      const button = (text: string) =>
        renderer!.root.findAll(
          node =>
            node.props.accessibilityRole === 'button' &&
            node.findAllByProps({ children: text }).length > 0,
        )[0];
      await act(async () => button('Pair with a Device').props.onPress());
      const password = renderer!.root.findByProps({
        accessibilityLabel: 'Master password',
      });
      await act(async () => password.props.onChangeText('test-only'));
      await act(async () => button('Import vault').props.onPress());
      expect(Boolean(button('New record'))).toBe(editable);
      expect(
        renderer!.root.findAllByProps({
          children:
            'Offline edits are unavailable. Lock and unlock the vault to retry.',
        }).length > 0,
      ).toBe(!editable);
      expect(
        renderer!.root.findAllByProps({ children: 'Unlock your vault' }),
      ).toHaveLength(0);
      expect(vault.unlock).not.toHaveBeenCalled();
    } finally {
      await act(async () => renderer?.unmount());
      AppState.currentState = previous;
    }
  },
);

test('cancelling an import discards a late success response', async () => {
  const previous = AppState.currentState;
  AppState.currentState = 'active';
  jest
    .mocked(vault.pairingStatus)
    .mockResolvedValueOnce('{"stage":"transferReady"}');
  let finishImport: (value: string) => void = () => {};
  let finishCancel: (value: boolean) => void = () => {};
  jest.mocked(vault.installFirstVault).mockReturnValueOnce(
    new Promise(resolve => {
      finishImport = resolve;
    }),
  );
  jest.mocked(vault.cancelFirstTransfer).mockReturnValueOnce(
    new Promise(resolve => {
      finishCancel = resolve;
    }),
  );
  const installed = jest.fn();
  const back = jest.fn();
  let renderer: ReactTestRenderer.ReactTestRenderer | undefined;
  try {
    await act(async () => {
      renderer = ReactTestRenderer.create(
        <PairingScreen back={back} installed={installed} />,
      );
    });
    const press = async (text: string) => {
      const button = renderer!.root.findAll(
        node =>
          node.props.accessibilityRole === 'button' &&
          node.findAllByProps({ children: text }).length > 0,
      )[0];
      await act(async () => {
        button.props.onPress();
      });
    };
    const password = renderer!.root.findByProps({
      accessibilityLabel: 'Master password',
    });
    await act(async () => password.props.onChangeText('test-only'));
    await press('Import vault');
    await press('Cancel transfer');
    await act(async () => finishImport('INSTALLED'));
    expect(installed).not.toHaveBeenCalled();
    await act(async () => finishCancel(true));
    expect(back).toHaveBeenCalledTimes(1);
  } finally {
    await act(async () => renderer?.unmount());
    AppState.currentState = previous;
  }
});

test('foreground sync reviews masked edits and deletion, then refreshes stale choices', async () => {
  const previous = AppState.currentState;
  AppState.currentState = 'active';
  jest.useFakeTimers();
  jest.mocked(vault.status).mockResolvedValue('UNLOCKED');
  const fields = {
    title: 'Mail',
    login: 'private-user',
    password: 'private-password',
    notes: 'private-note',
    website: '',
    tags: [],
  };
  Object.assign(vault, {
    syncStatus: jest.fn().mockResolvedValue(
      JSON.stringify({
        pending: 2,
        conflicts: ['doc'],
        lastSuccess: null,
        recoveryRequired: true,
      }),
    ),
    syncNow: jest.fn().mockResolvedValue('OFFLINE'),
    syncConflict: jest.fn().mockResolvedValue(
      JSON.stringify([
        { head: 'a', fields },
        { head: 'b', fields: null },
      ]),
    ),
    resolveConflict: jest.fn().mockResolvedValue('CHANGED'),
  });
  let renderer: ReactTestRenderer.ReactTestRenderer | undefined;
  try {
    await act(async () => {
      renderer = ReactTestRenderer.create(<App />);
    });
    expect(vault.syncNow).toHaveBeenCalledTimes(1);
    await act(async () => {
      jest.advanceTimersByTime(30000);
    });
    expect(vault.syncNow).toHaveBeenCalledTimes(2);
    const press = async (name: string) => {
      const button = renderer!.root.findAllByProps({
        accessibilityLabel: name,
      })[0];
      expect(button).toBeDefined();
      await act(async () => {
        button.props.onPress();
      });
    };
    await press('Vault actions');
    await press('Wi-Fi sync');
    expect(
      renderer!.root.findAllByProps({
        children: 'Some changes need recovery. They are saved on this device.',
      }).length,
    ).toBeGreaterThan(0);
    await press('Sync now');
    expect(vault.syncNow).toHaveBeenCalledTimes(3);
    await press('Review conflict 1');
    expect(JSON.stringify(renderer!.toJSON())).not.toContain('private-');
    await press('Reveal version 1');
    expect(JSON.stringify(renderer!.toJSON())).toContain('private-password');
    await press('Keep deletion');
    expect(vault.resolveConflict).not.toHaveBeenCalled();
    await press('Confirm deletion');
    expect(vault.resolveConflict).toHaveBeenCalledWith('doc', '["a","b"]', 'b');
    expect(vault.syncConflict).toHaveBeenCalledTimes(2);
    expect(JSON.stringify(renderer!.toJSON())).not.toContain('private-');
    expect(
      renderer!.root.findAllByProps({ accessibilityLabel: 'Confirm deletion' }),
    ).toHaveLength(0);
    await act(async () => renderer?.unmount());
    jest.advanceTimersByTime(30000);
    expect(vault.syncNow).toHaveBeenCalledTimes(3);
  } finally {
    await act(async () => renderer?.unmount());
    jest.useRealTimers();
    AppState.currentState = previous;
  }
});

test('authenticated removal leaves a read-only copy and a persistent sync status', async () => {
  const previous = AppState.currentState;
  AppState.currentState = 'active';
  jest.useFakeTimers();
  jest.mocked(vault.status).mockResolvedValue('UNLOCKED');
  const syncNow = jest
    .fn()
    .mockResolvedValueOnce('OFFLINE')
    .mockImplementation(async () => {
      jest.mocked(vault.status).mockResolvedValue('UNLOCKED_DISCONNECTED');
      return 'REMOVED';
    });
  const removalNotice = jest.fn().mockResolvedValue(true);
  const acknowledgeRemovalNotice = jest.fn().mockImplementation(async () => {
    removalNotice.mockResolvedValue(false);
    return true;
  });
  Object.assign(vault, {
    syncStatus: jest
      .fn()
      .mockResolvedValue(
        JSON.stringify({ pending: 1, conflicts: [], lastSuccess: null }),
      ),
    syncNow,
    removalNotice,
    acknowledgeRemovalNotice,
  });
  let renderer: ReactTestRenderer.ReactTestRenderer | undefined;
  const byLabel = (accessibilityLabel: string) =>
    renderer!.root.findAllByProps({ accessibilityLabel });
  const press = async (name: string) => {
    expect(byLabel(name)[0]).toBeDefined();
    await act(async () => byLabel(name)[0].props.onPress());
  };
  const hasText = (value: string) =>
    renderer!.root.findAllByProps({ children: value }).length > 0;

  try {
    await act(async () => {
      renderer = ReactTestRenderer.create(<App />);
    });
    expect(syncNow).toHaveBeenCalledTimes(1);
    expect(hasText('Sync disconnected')).toBe(false);
    expect(byLabel('New record').length).toBeGreaterThan(0);

    await act(async () => jest.advanceTimersByTime(30_000));
    expect(hasText('This phone was removed from Wi-Fi sync.')).toBe(true);
    expect(byLabel('New record')).toHaveLength(0);
    await press('Dismiss removal notice');
    expect(acknowledgeRemovalNotice).toHaveBeenCalledTimes(1);
    expect(hasText('This phone was removed from Wi-Fi sync.')).toBe(false);
    await press('Vault actions');
    await press('Wi-Fi sync');
    expect(hasText('Sync disconnected')).toBe(true);
    expect(byLabel('Sync now')).toHaveLength(0);
    await act(async () => jest.advanceTimersByTime(60_000));
    expect(syncNow).toHaveBeenCalledTimes(2);

    await act(async () => renderer?.unmount());
    await act(async () => {
      renderer = ReactTestRenderer.create(<App />);
    });
    expect(hasText('This phone was removed from Wi-Fi sync.')).toBe(false);
    expect(byLabel('New record')).toHaveLength(0);
    await press('Vault actions');
    await press('Wi-Fi sync');
    expect(hasText('Sync disconnected')).toBe(true);
    expect(syncNow).toHaveBeenCalledTimes(2);
  } finally {
    await act(async () => renderer?.unmount());
    jest.mocked(vault.status).mockResolvedValue('MISSING');
    jest.useRealTimers();
    AppState.currentState = previous;
  }
});

describe('rejoining a disconnected vault', () => {
  let renderer: ReactTestRenderer.ReactTestRenderer | undefined;
  let previous: typeof AppState.currentState;
  let appStateListeners: Set<(next: AppStateStatus) => void>;
  const originalAddEventListener = AppState.addEventListener;

  const button = (name: string) =>
    renderer!.root.findAll(
      node =>
        node.props.accessibilityRole === 'button' &&
        (node.props.accessibilityLabel === name ||
          node.findAllByProps({ children: name }).length > 0),
    )[0];

  async function press(name: string) {
    const action = button(name);
    expect(action).toBeDefined();
    await act(async () => action.props.onPress());
  }

  beforeEach(async () => {
    previous = AppState.currentState;
    AppState.currentState = 'active';
    jest.useFakeTimers();
    appStateListeners = new Set();
    AppState.addEventListener = (event, listener) => {
      const onChange = listener as (next: AppStateStatus) => void;
      if (event === 'change') appStateListeners.add(onChange);
      return {
        remove: () => {
          appStateListeners.delete(onChange);
        },
      };
    };
    jest.mocked(vault.status).mockResolvedValue('UNLOCKED_DISCONNECTED');
    jest.mocked(vault.beginRejoin).mockReset().mockResolvedValue('READY');
    jest.mocked(vault.pairingStatus).mockResolvedValue('{"stage":"idle"}');
    jest.mocked(vault.cancelFirstTransfer).mockClear();
    jest
      .mocked(vault.scanPairingInvitation)
      .mockReset()
      .mockResolvedValue('CANCELLED');
    jest.mocked(vault.syncStatus).mockResolvedValue('null');
    await act(async () => {
      renderer = ReactTestRenderer.create(<App />);
    });
    await press('Vault actions');
    await press('Wi-Fi sync');
  });

  afterEach(async () => {
    await act(async () => renderer?.unmount());
    renderer = undefined;
    jest.mocked(vault.status).mockResolvedValue('MISSING');
    jest.mocked(vault.pairingStatus).mockResolvedValue('{"stage":"idle"}');
    jest.mocked(vault.hasRecoveryArchive).mockResolvedValue(false);
    AppState.addEventListener = originalAddEventListener;
    jest.useRealTimers();
    AppState.currentState = previous;
  });

  test('prepares the archive on one tap and starts scanning only after success', async () => {
    jest
      .mocked(vault.beginRejoin)
      .mockRejectedValueOnce({ code: 'REJOIN_VERIFY_FAILED' });
    await press('Rejoin vault');
    expect(vault.beginRejoin).toHaveBeenCalledTimes(1);
    expect(vault.scanPairingInvitation).not.toHaveBeenCalled();
    expect(JSON.stringify(renderer!.toJSON())).toContain(
      'Your local vault is still available',
    );
    await press('Rejoin vault');
    expect(vault.beginRejoin).toHaveBeenCalledTimes(2);
    expect(vault.scanPairingInvitation).toHaveBeenCalledTimes(1);
    expect(button('Scan pairing QR')).toBeDefined();
  });

  test('cancels back to the read-only offline vault and can retry', async () => {
    await press('Rejoin vault');
    await press('Cancel rejoin');
    expect(vault.cancelFirstTransfer).toHaveBeenCalledTimes(1);
    expect(button('Vault actions')).toBeDefined();
    expect(button('New record')).toBeUndefined();
    await press('Vault actions');
    await press('Wi-Fi sync');
    await press('Rejoin vault');
    expect(button('Scan pairing QR')).toBeDefined();
  });

  test('can discard an unfinished pairing and scan again without recreating the archive', async () => {
    jest.mocked(vault.pairingStatus).mockResolvedValue('{"stage":"pending"}');
    jest
      .mocked(vault.discardPendingPairing)
      .mockImplementationOnce(async () => {
        jest.mocked(vault.pairingStatus).mockResolvedValue('{"stage":"idle"}');
        return true;
      });
    await press('Rejoin vault');
    await press('Discard pending pairing');
    await act(async () => jest.advanceTimersByTime(400));
    expect(button('Scan pairing QR')).toBeDefined();
    expect(vault.beginRejoin).toHaveBeenCalledTimes(1);
    expect(vault.discardPendingPairing).toHaveBeenCalledTimes(1);
  });

  test('continues pairing when the Android scanner pauses the app and locks the offline vault', async () => {
    await press('Rejoin vault');
    expect(vault.scanPairingInvitation).toHaveBeenCalledTimes(1);
    await act(async () => {
      AppState.currentState = 'background';
      appStateListeners.forEach(listener => listener('background'));
    });

    jest.mocked(vault.status).mockResolvedValue('LOCKED');
    jest
      .mocked(vault.pairingStatus)
      .mockResolvedValue('{"stage":"transferReady"}');
    await act(async () => {
      AppState.currentState = 'active';
      appStateListeners.forEach(listener => listener('active'));
      jest.advanceTimersByTime(400);
    });
    expect(button('Verify and rejoin')).toBeDefined();
    expect(button('Unlock vault')).toBeUndefined();
    await press('Cancel rejoin');
    expect(button('Unlock vault')).toBeDefined();
  });

  test('offers recovery after the incoming vault has been activated', async () => {
    await press('Rejoin vault');
    jest
      .mocked(vault.pairingStatus)
      .mockResolvedValue('{"stage":"transferReady"}');
    await act(async () => jest.advanceTimersByTime(400));
    const password = renderer!.root.findByProps({
      accessibilityLabel: 'Master password',
    });
    await act(async () => password.props.onChangeText('test-only'));
    jest.mocked(vault.installFirstVault).mockImplementationOnce(async () => {
      jest.mocked(vault.status).mockResolvedValue('UNLOCKED');
      jest.mocked(vault.hasRecoveryArchive).mockResolvedValue(true);
      return 'INSTALLED';
    });
    await press('Verify and rejoin');
    expect(vault.installFirstVault).toHaveBeenLastCalledWith('test-only');
    expect(button('Review recovery archive')).toBeDefined();
    await press('Go to vault');
    await press('Vault actions');
    await press('Recovery');
    expect(button('Unlock archive')).toBeDefined();
  });
});

test('duplicate enrollment tells Android the saved pairing was kept', async () => {
  const previous = AppState.currentState;
  AppState.currentState = 'active';
  jest
    .mocked(vault.scanPairingInvitation)
    .mockResolvedValueOnce('ALREADY_PAIRED');
  let renderer: ReactTestRenderer.ReactTestRenderer | undefined;
  try {
    await act(async () => {
      renderer = ReactTestRenderer.create(
        <PairingScreen back={jest.fn()} installed={jest.fn()} />,
      );
    });
    const scan = renderer!.root.findAll(
      node =>
        node.props.accessibilityRole === 'button' &&
        node.findAllByProps({ children: 'Scan pairing QR' }).length > 0,
    )[0];
    await act(async () => scan.props.onPress());
    expect(JSON.stringify(renderer!.toJSON())).toContain('Already paired');
  } finally {
    await act(async () => renderer?.unmount());
    AppState.currentState = previous;
  }
});

test('the removal notice waits for local storage to save verified evidence', async () => {
  const previous = AppState.currentState;
  AppState.currentState = 'active';
  jest.useFakeTimers();
  jest.mocked(vault.status).mockResolvedValue('UNLOCKED');
  const syncNow = jest.fn().mockResolvedValue('REMOVAL_STORAGE_UNAVAILABLE');
  const retryRemovalEvidence = jest
    .fn()
    .mockResolvedValue('UNLOCKED_DISCONNECTED');
  const removalNotice = jest.fn().mockResolvedValue(true);
  Object.assign(vault, {
    syncStatus: jest
      .fn()
      .mockResolvedValue(
        JSON.stringify({ pending: 1, conflicts: [], lastSuccess: null }),
      ),
    syncNow,
    retryRemovalEvidence,
    removalNotice,
  });
  let renderer: ReactTestRenderer.ReactTestRenderer | undefined;
  const byLabel = (accessibilityLabel: string) =>
    renderer!.root.findAllByProps({ accessibilityLabel });

  try {
    await act(async () => {
      renderer = ReactTestRenderer.create(<App />);
    });
    expect(byLabel('New record')).toHaveLength(0);
    expect(removalNotice).not.toHaveBeenCalled();
    expect(retryRemovalEvidence).not.toHaveBeenCalled();
    await act(async () => jest.advanceTimersByTime(30_000));
    expect(retryRemovalEvidence).toHaveBeenCalledTimes(1);
    expect(removalNotice).toHaveBeenCalledTimes(1);
    expect(byLabel('Dismiss removal notice').length).toBeGreaterThan(0);
    expect(syncNow).toHaveBeenCalledTimes(1);
  } finally {
    await act(async () => renderer?.unmount());
    jest.mocked(vault.status).mockResolvedValue('MISSING');
    jest.useRealTimers();
    AppState.currentState = previous;
  }
});
