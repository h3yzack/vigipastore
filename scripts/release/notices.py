#!/usr/bin/env python3
"""Collect dependency metadata and supplied license texts for distribution review."""
import argparse
import json
from pathlib import Path
import shutil


def collect(root, metadata, output):
    if not (root / 'desktop/node_modules').is_dir():
        raise ValueError('Run npm ci --prefix desktop before collecting notices')
    if output.exists():
        raise ValueError('Notice output must not already exist')
    output.mkdir(parents=True)
    shutil.copy2(root / 'LICENSE', output / 'VigiPastore-LICENSE')
    entries = []
    missing = []
    packages = [('cargo', p['name'], p['version'], p.get('license'), Path(p['manifest_path']).parent)
                for p in metadata['packages']]
    for manifest in sorted((root / 'desktop/node_modules').rglob('package.json')):
        if manifest.is_symlink():
            continue
        data = json.loads(manifest.read_text(encoding='utf-8'))
        if data.get('name') and data.get('version'):
            packages.append(('npm', data['name'], data['version'], data.get('license'), manifest.parent))
    for index, (ecosystem, name, version, license_id, directory) in enumerate(sorted(packages, key=lambda p: p[:3])):
        texts = []
        for path in sorted(directory.iterdir()):
            if path.is_file() and not path.is_symlink() and path.name.lower().startswith(('license', 'licence', 'copying', 'notice', 'copyright')):
                target = output / 'texts' / str(index) / path.name
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, target)
                texts.append(target.relative_to(output).as_posix())
        entry = {'ecosystem': ecosystem, 'name': name, 'version': version, 'license': license_id, 'texts': texts}
        entries.append(entry)
        if not license_id or not texts:
            missing.append({'ecosystem': ecosystem, 'name': name, 'version': version, 'missing': 'license identifier or packaged text'})
    report = {'scope': 'Cargo metadata packages and installed npm packages, including build and development dependencies; not a legal compatibility determination',
              'packages': entries, 'needs_review': missing}
    (output / 'dependency-inventory.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8', newline='\n')
    (output / 'README.txt').write_text('VigiPastore is GPL-3.0-only. See VigiPastore-LICENSE and the matching source archive.\nDependency inventory includes build/development packages as well as runtime packages.\nReview needs_review and platform SDK/installer redistributions before publishing.\nNo license compatibility approval is implied by this collection.\n', encoding='utf-8', newline='\n')
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument('--metadata', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = collect(args.root, json.loads(args.metadata.read_text(encoding='utf-8')), args.output)
    print(f"Collected {len(result['packages'])} package entries; {len(result['needs_review'])} need license review")
