import React from 'react';
import { AppState } from 'react-native';
import ReactTestRenderer, { act } from 'react-test-renderer';
import RecoveryScreen from '../RecoveryScreen';
import vault from '../specs/NativeVault';

jest.mock('../specs/NativeVault', () => ({
  listRecoveryArchives: jest.fn(),
  openRecoveryArchive: jest.fn(),
  listRecoveryRecords: jest.fn(),
  readRecoveryRecord: jest.fn(),
  importRecoveryRecords: jest.fn(),
  closeRecoveryArchive: jest.fn(),
}));

const archived = {
  title: 'Mail',
  login: 'offline@example.test',
  password: 'archived-test-secret',
  website: '',
  notes: '',
  tags: [],
};
const current = { ...archived, password: 'current-test-secret' };
const row = {
  id: 'mail/device:1',
  recordId: 'mail',
  version: 'device:1',
  status: 'different',
  title: 'Mail',
  token: '0011',
};

let renderer: ReactTestRenderer.ReactTestRenderer;
let previous: typeof AppState.currentState;
let back: jest.Mock;

const byLabel = (accessibilityLabel: string) =>
  renderer.root.findAllByProps({ accessibilityLabel })[0];
const printed = () =>
  renderer.root
    .findAll(node => node.children.some(child => typeof child === 'string'))
    .flatMap(node => node.children.filter(child => typeof child === 'string'))
    .join(' ');
async function press(name: string) {
  const button = byLabel(name);
  expect(button).toBeDefined();
  expect(button.props.disabled).not.toBe(true);
  await act(async () => button.props.onPress());
}

beforeEach(async () => {
  previous = AppState.currentState;
  AppState.currentState = 'active';
  jest.clearAllMocks();
  back = jest.fn();
  jest
    .mocked(vault.listRecoveryArchives)
    .mockResolvedValue(
      JSON.stringify([{ id: 'archive-a', createdAt: 1_700_000_000_000 }]),
    );
  jest.mocked(vault.openRecoveryArchive).mockResolvedValue('OPENED');
  jest
    .mocked(vault.listRecoveryRecords)
    .mockResolvedValue(JSON.stringify([row]));
  jest
    .mocked(vault.readRecoveryRecord)
    .mockResolvedValue(JSON.stringify({ ...row, archived, current }));
  await act(async () => {
    renderer = ReactTestRenderer.create(<RecoveryScreen back={back} />);
  });
  const password = byLabel('Archive master password');
  await act(async () => password.props.onChangeText('old-password'));
  await press('Unlock archive');
});

afterEach(async () => {
  await act(async () => renderer?.unmount());
  AppState.currentState = previous;
});

test('shows compared credentials only after an explicit reveal', async () => {
  expect(vault.openRecoveryArchive).toHaveBeenCalledWith(
    'archive-a',
    'old-password',
  );
  expect(printed()).not.toContain('archived-test-secret');
  await press('Compare Mail');
  expect(printed()).not.toContain('archived-test-secret');
  expect(printed()).not.toContain('current-test-secret');
  await press('Reveal credentials');
  expect(printed()).toContain('archived-test-secret');
  expect(printed()).toContain('current-test-secret');
  await press('Hide credentials');
  expect(printed()).not.toContain('archived-test-secret');
});

test('clears a stale selection and requires a fresh comparison before importing', async () => {
  const updatedRow = { ...row, token: '0022' };
  jest
    .mocked(vault.importRecoveryRecords)
    .mockResolvedValueOnce('CHANGED')
    .mockResolvedValueOnce('IMPORTED');
  jest
    .mocked(vault.listRecoveryRecords)
    .mockResolvedValue(JSON.stringify([updatedRow]));
  expect(byLabel('Import selected as new').props.disabled).toBe(true);
  await press('Compare Mail');
  await press('Select archived version');
  await press('Back');
  await press('Import selected as new');
  expect(vault.importRecoveryRecords).toHaveBeenLastCalledWith(
    '[{"id":"mail/device:1","token":"0011"}]',
  );
  expect(printed()).toContain('Compare the updated versions');
  expect(byLabel('Import selected as new').props.disabled).toBe(true);
  jest
    .mocked(vault.readRecoveryRecord)
    .mockResolvedValue(JSON.stringify({ ...updatedRow, archived, current }));
  await press('Compare Mail');
  await press('Select archived version');
  await press('Back');
  await press('Import selected as new');
  expect(vault.importRecoveryRecords).toHaveBeenLastCalledWith(
    '[{"id":"mail/device:1","token":"0022"}]',
  );
  expect(printed()).toContain('imported as new records');
  expect(byLabel('Import selected as new').props.disabled).toBe(true);
});
