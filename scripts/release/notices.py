#!/usr/bin/env python3
"""Collect target-scoped notice evidence without discarding unresolved entries."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil

TARGETS = ('aarch64-apple-darwin', 'x86_64-pc-windows-msvc')


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def contained(base, name):
    relative = Path(name)
    path = base / relative
    if relative.is_absolute() or not path.resolve().is_relative_to(base.resolve()) or path.is_symlink():
        raise ValueError('Notice path must stay within its source directory')
    if not path.is_file():
        raise ValueError('Notice source is not a regular file')
    return path


def checked_bytes(path, expected):
    data = path.read_bytes()
    if not isinstance(expected, str) or not re.fullmatch('[0-9a-f]{64}', expected) or sha256(data) != expected:
        raise ValueError('Reviewed notice source hash changed')
    return data


def cargo_roles(metadata, target):
    if not target:
        return {}
    if target not in TARGETS:
        raise ValueError('Unsupported release notice target')
    graph = metadata.get('resolve') or {}
    nodes = {node['id']: node for node in graph.get('nodes', [])}
    packages = {p['id']: p for p in metadata['packages']}
    if graph.get('root') not in nodes or graph['root'] not in packages:
        raise ValueError('Target collection requires a filtered Cargo resolve graph')
    roles = {}
    todo = [(graph['root'], 'normal')]
    while todo:
        pid, role = todo.pop()
        if pid not in nodes or pid not in packages:
            raise ValueError('Incomplete Cargo resolve graph')
        seen = roles.setdefault(pid, set())
        if role in seen:
            continue
        seen.add(role)
        for dep in nodes[pid]['deps']:
            if dep['pkg'] not in packages:
                raise ValueError('Cargo dependency is missing metadata')
            macro = any('proc-macro' in t['kind'] for t in packages[dep['pkg']]['targets'])
            for kind in dep['dep_kinds']:
                if kind['kind'] == 'dev':
                    continue
                if kind['kind'] not in (None, 'normal', 'build'):
                    raise ValueError('Unknown Cargo dependency kind')
                next_role = 'build' if role == 'build' or kind['kind'] == 'build' or macro else 'normal'
                todo.append((dep['pkg'], next_role))
    return roles


def npm_runtime(root, tree, target):
    if not target:
        return None
    if not isinstance(tree, dict) or not isinstance(tree.get('dependencies'), dict):
        raise ValueError('Target collection requires npm production dependency metadata')
    manifest = root / 'desktop/package.json'
    if manifest.exists():
        direct = json.loads(manifest.read_text(encoding='utf-8')).get('dependencies', {})
        if not set(direct).issubset(tree['dependencies']):
            raise ValueError('npm production tree omits a declared runtime dependency')
    result = set()
    def walk(deps):
        for name, data in deps.items():
            if not isinstance(data.get('version'), str):
                raise ValueError('npm production package is missing its version')
            result.add((name, data['version']))
            walk(data.get('dependencies', {}))
    walk(tree['dependencies'])
    return result


def load_overrides(root):
    path = root / 'desktop/notices/overrides.json'
    if not path.exists():
        return {}, set()
    data = json.loads(path.read_text(encoding='utf-8'))
    if data.get('schema_version', 1) != 1:
        raise ValueError('Unsupported notice override schema')
    result = {}
    names = set()
    for entry in data['entries']:
        key = (entry['ecosystem'], entry['name'], entry['version'])
        if key in result or not isinstance(entry.get('complete'), bool):
            raise ValueError('Duplicate or invalid reviewed notice entry')
        if not entry['complete'] and not entry.get('pending'):
            raise ValueError('Incomplete notice must explain its outstanding review')
        result[key] = entry
        names.add(key[:2])
    return result, names


def reviewed_texts(root, package, entry, output, index):
    if entry['license'] != package['license']:
        raise ValueError('Reviewed package license declaration changed')
    expected_vcs = entry.get('cargo_vcs')
    if expected_vcs:
        vcs = json.loads((package['directory'] / '.cargo_vcs_info.json').read_text(encoding='utf-8'))
        if vcs.get('git', {}).get('sha1') != expected_vcs['commit'] or vcs.get('path_in_vcs', '') != expected_vcs['path']:
            raise ValueError('Reviewed Cargo source commit changed')
    copied = []
    provenance = []
    for number, text in enumerate(entry.get('texts', [])):
        if 'package_path' in text:
            path = contained(package['directory'], text['package_path'])
            data = checked_bytes(path, text['package_sha256'])
            start, end = text['start'], text['end']
            if not isinstance(start, int) or not isinstance(end, int) or not 0 <= start < end <= len(data):
                raise ValueError('Invalid embedded notice boundaries')
            data = data[start:end]
        else:
            path = contained(root / 'desktop/notices', text['path'])
            data = checked_bytes(path, text['sha256'])
        target = output / 'texts' / str(index) / f'reviewed-{number}.txt'
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        copied.append(target.relative_to(output).as_posix())
        provenance.append({'text': copied[-1], 'sha256': sha256(data), 'source': text['source']})
    return copied, provenance


def collect(root, metadata, output, target=None, npm_tree=None, target_metadata=None):
    if not (root / 'desktop/node_modules').is_dir():
        raise ValueError('Run npm ci --prefix desktop before collecting notices')
    if output.exists():
        raise ValueError('Notice output must not already exist')
    filtered = target_metadata if target_metadata is not None else metadata
    if target_metadata is not None:
        if (metadata.get('resolve') or {}).get('root') != (filtered.get('resolve') or {}).get('root'):
            raise ValueError('Full and filtered metadata must describe the same root crate')
        full_ids = {p['id'] for p in metadata['packages']}
        if not {p['id'] for p in filtered['packages']}.issubset(full_ids):
            raise ValueError('Filtered target packages differ from the full inventory')
    graph_roles = cargo_roles(filtered, target)
    runtime = npm_runtime(root, npm_tree, target)
    overrides, reviewed_names = load_overrides(root)
    output.mkdir(parents=True)
    shutil.copy2(root / 'LICENSE', output / 'VigiPastore-LICENSE')
    packages = []
    for p in metadata['packages']:
        packages.append({'ecosystem': 'cargo', 'name': p['name'], 'version': p['version'], 'license': p.get('license'),
                         'directory': Path(p['manifest_path']).parent, 'license_file': p.get('license_file'),
                         'roles': sorted(graph_roles.get(p.get('id'), set())) if target else ['unclassified']})
    installed = set()
    for manifest in sorted((root / 'desktop/node_modules').rglob('package.json')):
        if manifest.is_symlink():
            continue
        data = json.loads(manifest.read_text(encoding='utf-8'))
        if data.get('name') and data.get('version'):
            pair = (data['name'], data['version'])
            installed.add(pair)
            packages.append({'ecosystem': 'npm', 'name': pair[0], 'version': pair[1], 'license': data.get('license'),
                             'directory': manifest.parent,
                             'roles': ['unclassified'] if runtime is None else ['normal'] if pair in runtime else ['tool']})
    if runtime is not None and not runtime.issubset(installed):
        raise ValueError('Production npm packages are missing from installed inventory')
    entries, missing, out_of_scope, source_notices = [], [], [], []
    for index, package in enumerate(sorted(packages, key=lambda p: (p['ecosystem'], p['name'], p['version']))):
        ecosystem, name, version, license_id, directory = (package[k] for k in ('ecosystem', 'name', 'version', 'license', 'directory'))
        texts, provenance = [], []
        candidates = [p for p in directory.iterdir() if p.is_file() and not p.is_symlink()
                      and p.name.lower().startswith(('license', 'licence', 'copying', 'notice', 'copyright'))]
        if package.get('license_file'):
            declared = Path(package['license_file'])
            if declared.is_absolute():
                try:
                    declared = declared.relative_to(directory)
                except ValueError as error:
                    raise ValueError('Declared license file escapes package') from error
            candidates.append(contained(directory, declared))
        for path in sorted(set(candidates)):
            target_file = output / 'texts' / str(index) / path.name
            target_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, target_file)
            texts.append(target_file.relative_to(output).as_posix())
        project = ecosystem == 'cargo' and (
            (name == 'vigipastore-core' and directory.resolve() == (root / 'core').resolve()) or
            (name == 'vigipastore-pairing' and directory.resolve() == (root / 'pairing').resolve()) or
            (name == 'vigipastore-desktop' and directory.resolve() == (root / 'desktop/src-tauri').resolve()))
        if project:
            if license_id != 'GPL-3.0-only':
                raise ValueError('Project crate no longer declares its shared GPL license')
            texts.append('VigiPastore-LICENSE')
            provenance.append({'text': 'VigiPastore-LICENSE', 'sha256': sha256((root / 'LICENSE').read_bytes()), 'source': 'repository:LICENSE'})
        key = (ecosystem, name, version)
        override = overrides.get(key)
        if key[:2] in reviewed_names and not override:
            raise ValueError(f'Reviewed notice version changed: {ecosystem}/{name}/{version}')
        pending = None
        if override:
            extra, evidence = reviewed_texts(root, package, override, output, index)
            texts.extend(extra)
            provenance.extend(evidence)
            if override.get('source_code'):
                source_notices.append(f"{name} {version}\nDeclared license: {license_id}\nSource: {override['source_code']}\n")
            if not override['complete']:
                pending = override['pending']
        if not license_id:
            pending = 'license identifier missing' + ('; ' + pending if pending else '')
        if not texts and not pending:
            pending = 'packaged notice text missing'
        entry = {'ecosystem': ecosystem, 'name': name, 'version': version, 'license': license_id,
                 'texts': texts, 'roles': package['roles'], 'notice_status': 'review_pending' if pending else 'text_collected',
                 'provenance': provenance}
        entries.append(entry)
        if pending:
            gap = {'ecosystem': ecosystem, 'name': name, 'version': version, 'missing': pending}
            if target and (not package['roles'] or package['roles'] == ['tool']):
                out_of_scope.append(gap)
            else:
                missing.append(gap)
    report = {'target': target, 'scope': 'Full Cargo and installed npm inventory retained; roles classify filtered target graph and production npm tree. Notice collection is not legal compatibility approval.',
              'packages': entries, 'needs_review': missing, 'out_of_scope_gaps': out_of_scope}
    (output / 'dependency-inventory.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8', newline='\n')
    (output / 'SOURCE-NOTICES.txt').write_text('\n'.join(source_notices), encoding='utf-8', newline='\n')
    (output / 'README.txt').write_text(
        'VigiPastore is GPL-3.0-only. See VigiPastore-LICENSE and the matching source archive.\n'
        'All metadata entries are retained, including build, development and other-target packages.\n'
        'needs_review contains unresolved normal/build/unclassified entries; out_of_scope_gaps retains other-target/tool gaps.\n'
        'text_collected means notice material was collected, not that compatibility or all distribution obligations were approved.\n'
        'Review policy-only entries, SOURCE-NOTICES.txt and platform SDK/installer redistributions before publication.\n',
        encoding='utf-8', newline='\n')
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument('--metadata', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--target', choices=TARGETS)
    parser.add_argument('--npm-tree', type=Path)
    parser.add_argument('--target-metadata', type=Path)
    args = parser.parse_args()
    if args.target and not args.target_metadata:
        parser.error('--target requires separately filtered --target-metadata; --metadata retains the full inventory')
    tree = json.loads(args.npm_tree.read_text(encoding='utf-8')) if args.npm_tree else None
    filtered = json.loads(args.target_metadata.read_text(encoding='utf-8')) if args.target_metadata else None
    result = collect(args.root, json.loads(args.metadata.read_text(encoding='utf-8')), args.output, args.target, tree, filtered)
    print(f"Collected {len(result['packages'])} package entries; {len(result['needs_review'])} active and {len(result['out_of_scope_gaps'])} other-target/tool gaps remain")
