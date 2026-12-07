"""Verify the application inside a macOS disk image without executing it."""
from contextlib import contextmanager
import json
import hashlib
import os
from pathlib import Path
import plistlib
import subprocess
import tempfile

CREDENTIALS = ('APPLE_CERTIFICATE', 'APPLE_CERTIFICATE_PASSWORD', 'APPLE_SIGNING_IDENTITY',
               'APPLE_API_ISSUER', 'APPLE_API_KEY', 'APPLE_API_KEY_CONTENT')


def require_credentials(environ):
    missing = [name for name in CREDENTIALS if not isinstance(environ.get(name), str) or not environ[name].strip()]
    if missing:
        raise ValueError('Missing required signing credentials: ' + ', '.join(missing))


def command(args):
    try:
        result = subprocess.run([str(arg) for arg in args], text=True, encoding='utf-8',
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
    except (OSError, subprocess.SubprocessError) as error:
        raise ValueError('macOS verification tool unavailable: ' + Path(args[0]).name) from error
    if result.returncode:
        raise ValueError('macOS verification failed: ' + Path(args[0]).name)
    return result.stdout + result.stderr


def verify_app(app, identity, bundle_identifier, run=None):
    run = run or command
    if app.is_symlink() or not app.is_dir():
        raise ValueError('Expected a regular application bundle')
    info = app / 'Contents/Info.plist'
    if info.is_symlink() or not info.is_file() or not info.resolve().is_relative_to(app.resolve()) or info.stat().st_size > 1024 * 1024:
        raise ValueError('Missing application identity')
    try:
        data = plistlib.loads(info.read_bytes())
        actual = json.dumps(data.get('VigiPastoreReleaseIdentity'), sort_keys=True, allow_nan=False)
        expected = json.dumps(identity, sort_keys=True, allow_nan=False)
    except (ValueError, TypeError, plistlib.InvalidFileException) as error:
        raise ValueError('Malformed application identity') from error
    if actual != expected or data.get('CFBundleIdentifier') != bundle_identifier:
        raise ValueError('Packaged application source/version/mode/profile differs from build source')
    if data.get('CFBundleShortVersionString') != identity['version']:
        raise ValueError('Application version differs from release identity')
    executable = data.get('CFBundleExecutable')
    if not isinstance(executable, str) or not executable or '/' in executable or '\\' in executable:
        raise ValueError('Unsafe application executable path')
    binary = app / 'Contents/MacOS' / executable
    if binary.is_symlink() or not binary.is_file() or not binary.resolve().is_relative_to(app.resolve()):
        raise ValueError('Missing application executable')
    with binary.open('rb') as stream:
        header = stream.read(8)
    if identity['platform'] != 'macos-arm64' or header != bytes.fromhex('cffaedfe0c000001'):
        raise ValueError('Expected a thin ARM64 Mach-O executable')
    run(['/usr/bin/codesign', '--verify', '--deep', '--strict', str(app)])
    details = run(['/usr/bin/codesign', '--display', '--verbose=4', str(app)])
    if identity['distribution_mode'] == 'experimental':
        if 'Signature=adhoc' not in details.splitlines():
            raise ValueError('Experimental package is not ad-hoc signed')
        return {'signed': False, 'notarized': False}
    if identity['distribution_mode'] != 'signed' or 'Authority=Developer ID Application:' not in details or 'Signature=adhoc' in details:
        raise ValueError('Developer ID application signature required')
    if 'TeamIdentifier=' not in details or 'TeamIdentifier=not set' in details or 'Timestamp=' not in details:
        raise ValueError('Developer ID signature lacks team or timestamp')
    run(['/usr/bin/xcrun', 'stapler', 'validate', str(app)])
    run(['/usr/sbin/spctl', '--assess', '--type', 'execute', str(app)])
    return {'signed': True, 'notarized': True}


@contextmanager
def mounted_dmg(path):
    with tempfile.TemporaryDirectory(prefix='vigipastore-image-') as directory:
        mount = Path(directory) / 'volume'; mount.mkdir()
        attached = False
        try:
            command(['/usr/bin/hdiutil', 'attach', '-readonly', '-nobrowse', '-mountpoint', str(mount), str(path)])
            attached = True
            yield mount
        finally:
            if attached or os.path.ismount(mount):
                command(['/usr/bin/hdiutil', 'detach', str(mount)])


def verify_resources(app, expected):
    def inventory(folder):
        if folder.is_symlink() or not folder.is_dir():
            raise ValueError('Missing bundled notices')
        result = {}
        for path in folder.rglob('*'):
            if path.is_symlink() or not (path.is_dir() or path.is_file()):
                raise ValueError('Unsafe bundled notices')
            if path.is_file():
                with path.open('rb') as stream:
                    result[path.relative_to(folder).as_posix()] = hashlib.file_digest(stream, 'sha256').hexdigest()
        return result
    embedded = app / 'Contents/Resources/licenses'
    if not embedded.resolve().is_relative_to(app.resolve()) or inventory(embedded) != inventory(expected):
        raise ValueError('Packaged notices differ from staged notices')


def verify_dmg(path, identity, product_name, bundle_identifier, resources=None):
    if path.is_symlink() or not path.is_file():
        raise ValueError('Expected a regular DMG')
    if not product_name or '/' in product_name or '\\' in product_name:
        raise ValueError('Unsafe application name')
    with mounted_dmg(path) as mount:
        app = mount / (product_name + '.app')
        receipt = verify_app(app, identity, bundle_identifier)
        if resources is not None:
            verify_resources(app, resources)
        return receipt
