#!/usr/bin/env python3
"""Select affected CI components and enforce explicit validation results."""
import argparse
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess

COMPONENTS = ('core', 'desktop', 'tooling')
FULL_MATRIX = {
    'core': ['macos-latest', 'windows-latest', 'ubuntu-latest'],
    'desktop': ['macos-latest', 'windows-latest'],
    'tooling': ['macos-latest', 'windows-latest', 'ubuntu-latest'],
}
SHA = re.compile(r'[0-9a-f]{40}\Z')


def select(paths):
    selected = dict.fromkeys(COMPONENTS, False)
    for path in paths:
        affected = set()
        if not isinstance(path, str) or not path or '\\' in path or PurePosixPath(path).is_absolute() or '..' in PurePosixPath(path).parts:
            affected.update(COMPONENTS)
        elif path.startswith(('.github/workflows/', '.github/actions/', 'scripts/ci/', '.cargo/')) or path in ('.gitattributes', '.gitignore', 'Cargo.toml', 'Cargo.lock') or path.startswith('rust-toolchain'):
            affected.update(COMPONENTS)
        elif path.startswith(('core/', 'pairing/')):
            affected.update(('core', 'desktop'))
            if path == 'core/creation-profile.json':
                affected.add('tooling')
        elif path.startswith('docs/vectors/'):
            affected.update(('core', 'desktop'))
        elif path.startswith('scripts/benchmarks/'):
            affected.add('core')
        elif path.startswith('scripts/release/') or path in ('.github/release.yml', 'docs/release-notes-template.md'):
            affected.add('tooling')
        elif path.startswith('desktop/'):
            affected.add('desktop')
            if path.startswith('desktop/src-tauri/'):
                affected.add('core')
            if path.startswith(('desktop/release/', 'desktop/notices/')) or path in ('desktop/package.json', 'desktop/package-lock.json', 'desktop/src-tauri/Cargo.toml', 'desktop/src-tauri/Cargo.lock', 'desktop/src-tauri/tauri.conf.json'):
                affected.add('tooling')
        elif path == 'LICENSE':
            affected.update(('desktop', 'tooling'))
        elif path.startswith(('docs/', '.github/ISSUE_TEMPLATE/', 'frontend/', 'backend/', 'deployments/')) or path in ('README.md', 'SECURITY.md', 'CONTRIBUTING.md', 'CHANGELOG.md', '.github/FUNDING.yml'):
            pass
        else:
            affected.update(COMPONENTS)
        for component in affected:
            selected[component] = True
    return selected


def changed_paths(root, event_name, event):
    """Return both sides of renames; None means the range cannot be trusted."""
    try:
        if not isinstance(event, dict):
            return None
        if event_name == 'pull_request':
            base = event['pull_request']['base']['sha']
            head = event['pull_request']['head']['sha']
        elif event_name == 'push':
            base, head = event['before'], event['after']
        else:
            return None
        if any(not isinstance(value, str) or not SHA.fullmatch(value) or value == '0' * 40 for value in (base, head)):
            return None
        prefix = ['git', '-C', str(root)]
        if event_name == 'pull_request':
            base = subprocess.check_output([*prefix, 'merge-base', base, head], stderr=subprocess.DEVNULL, text=True).strip()
        raw = subprocess.check_output([*prefix, 'diff', '--no-renames', '--name-only', '-z', base, head, '--'], stderr=subprocess.DEVNULL)
        return [path.decode('utf-8') for path in raw.split(b'\0') if path]
    except (KeyError, TypeError, OSError, UnicodeError, subprocess.SubprocessError):
        return None


def plan(event_name, paths):
    full = event_name != 'push' or paths is None
    selected = dict.fromkeys(COMPONENTS, True) if paths is None or event_name not in ('push', 'pull_request') else select(paths)
    output = dict(selected, mode='full' if full else 'integration')
    for component in COMPONENTS:
        platforms = FULL_MATRIX[component] if full else ['ubuntu-latest'] if component == 'tooling' else ['macos-latest']
        output[component + '_matrix'] = {'os': platforms}
    return output


def gate(planner, selected, result):
    return planner == 'success' and ((selected == 'true' and result == 'success') or (selected == 'false' and result == 'skipped'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    selection = sub.add_parser('plan')
    selection.add_argument('--root', type=Path, default=Path.cwd())
    selection.add_argument('--event-name', default=os.environ.get('GITHUB_EVENT_NAME', 'workflow_dispatch'))
    selection.add_argument('--event-file', type=Path, default=os.environ.get('GITHUB_EVENT_PATH'))
    selection.add_argument('--output', type=Path, default=os.environ.get('GITHUB_OUTPUT'))
    result = sub.add_parser('gate')
    result.add_argument('--planner', required=True)
    result.add_argument('--selected', required=True)
    result.add_argument('--result', required=True)
    args = parser.parse_args()
    if args.command == 'gate':
        if not gate(args.planner, args.selected, args.result):
            parser.exit(1, 'Selected CI validation did not succeed or the selection job failed.\n')
        print('Selected validation passed.' if args.selected == 'true' else 'No applicable changes; validation was not needed.')
        return
    try:
        event = json.loads(args.event_file.read_text(encoding='utf-8')) if args.event_file else {}
    except (ValueError, OSError):
        event = {}
    fields = plan(args.event_name, changed_paths(args.root, args.event_name, event))
    print(json.dumps(fields))
    if args.output:
        with args.output.open('a', encoding='utf-8', newline='\n') as stream:
            for key, value in fields.items():
                stream.write(f'{key}={json.dumps(value) if isinstance(value, (bool, dict)) else value}\n')


if __name__ == '__main__':
    main()
