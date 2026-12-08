import React from 'react';
import { AppState } from 'react-native';
import ReactTestRenderer, { act } from 'react-test-renderer';
import App from '../App';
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
