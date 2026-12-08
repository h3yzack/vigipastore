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
