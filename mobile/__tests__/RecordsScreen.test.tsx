import React from 'react';
import { AppState } from 'react-native';
import ReactTestRenderer, { act } from 'react-test-renderer';
import RecordsScreen from '../RecordsScreen';
import vault from '../specs/NativeVault';

jest.mock('../specs/NativeVault', () => ({
  listRecords: jest.fn(),
  readRecord: jest.fn(),
  copyCredential: jest.fn(),
  saveRecord: jest.fn(),
}));

const row = {
  id: 'a'.repeat(32),
  title: 'Example Mail',
  login: 'dummy@example.test',
};
const details = {
  ...row,
  password: 'dummy-only',
  website: '',
  notes: '',
  tags: ['a,b', ' spaced '],
  createdAt: 1000,
  modifiedAt: 2000,
};

test('copy stays masked and unchanged edits submit only editable fields', async () => {
  const previous = AppState.currentState;
  AppState.currentState = 'active';
  jest.useFakeTimers();
  jest.mocked(vault.listRecords).mockResolvedValue(JSON.stringify([row]));
  jest.mocked(vault.readRecord).mockResolvedValue(JSON.stringify(details));
  jest.mocked(vault.copyCredential).mockResolvedValue('');
  jest.mocked(vault.saveRecord).mockResolvedValue(row.id);
  let renderer: ReactTestRenderer.ReactTestRenderer | undefined;
  try {
    await act(async () => {
      renderer = ReactTestRenderer.create(<RecordsScreen lock={() => {}} />);
    });
    await act(async () => {
      jest.advanceTimersByTime(200);
    });
    const press = async (label: string) => {
      const button = renderer!.root.findAll(
        node =>
          node.props.accessibilityRole === 'button' &&
          (node.props.accessibilityLabel === label ||
            node.findAllByProps({ children: label }).length > 0),
      )[0];
      expect(button).toBeDefined();
      await act(async () => {
        button.props.onPress();
      });
    };
    await press('Example Mail');
    await press('Copy password');
    expect(vault.copyCredential).toHaveBeenCalledWith(row.id, true);
    expect(
      renderer!.root.findAllByProps({ children: 'dummy-only' }),
    ).toHaveLength(0);
    await press('Edit');
    await press('Save record');
    const [id, payload] = jest.mocked(vault.saveRecord).mock.calls[0];
    expect(id).toBe(row.id);
    expect(JSON.parse(payload)).toEqual({
      title: row.title,
      login: row.login,
      password: details.password,
      website: '',
      notes: '',
      tags: details.tags,
    });
    await press('Record actions');
    expect(
      renderer!.root.findAllByProps({ accessibilityLabel: 'Lock vault' }),
    ).toHaveLength(0);
    await press('Delete record');
    expect(
      renderer!.root.findAllByProps({ children: 'Delete record?' }).length,
    ).toBeGreaterThan(0);
    await press('Cancel');
    await press('Back');
    expect(
      renderer!.root.findAllByProps({ accessibilityLabel: 'New record' })
        .length,
    ).toBeGreaterThan(0);
  } finally {
    await act(async () => renderer?.unmount());
    jest.useRealTimers();
    AppState.currentState = previous;
  }
});

test('retries the current search when the native queue is full', async () => {
  const previous = AppState.currentState;
  AppState.currentState = 'active';
  jest.useFakeTimers();
  jest
    .mocked(vault.listRecords)
    .mockReset()
    .mockRejectedValueOnce({ code: 'BUSY' })
    .mockResolvedValueOnce(JSON.stringify([row]));
  let renderer: ReactTestRenderer.ReactTestRenderer | undefined;
  try {
    await act(async () => {
      renderer = ReactTestRenderer.create(<RecordsScreen lock={() => {}} />);
    });
    await act(async () => {
      jest.advanceTimersByTime(180);
    });
    expect(vault.listRecords).toHaveBeenCalledTimes(1);
    await act(async () => {
      jest.advanceTimersByTime(300);
    });
    expect(vault.listRecords).toHaveBeenCalledTimes(2);
    expect(
      renderer!.root.findAllByProps({ children: row.title }).length,
    ).toBeGreaterThan(0);
  } finally {
    await act(async () => renderer?.unmount());
    jest.useRealTimers();
    AppState.currentState = previous;
  }
});
