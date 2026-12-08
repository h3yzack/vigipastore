"""Cross-check the version 2 fixture with OpenSSL and PyCryptodome.

Requires PyCryptodome 4.7.0 and the openssl executable. Uses test-only secrets.
"""
import json
import hashlib
import hmac
from pathlib import Path
import subprocess

from Crypto.Cipher import ChaCha20_Poly1305

if not __debug__:
    raise RuntimeError('Reference checks require assertions; do not use python -O')

v = json.loads(Path(__file__).with_name('v2-test-vector.json').read_text(encoding='utf-8'))
raw = lambda name: bytes.fromhex(v[name])
# RFC 5869 appendix A.1 independently published HKDF-SHA-256 test case.
rfc = subprocess.check_output([
    'openssl', 'kdf', '-keylen', '42', '-kdfopt', 'digest:SHA256',
    '-kdfopt', 'hexkey:' + '0b' * 22, '-kdfopt', 'hexsalt:000102030405060708090a0b0c',
    '-kdfopt', 'hexinfo:f0f1f2f3f4f5f6f7f8f9', 'HKDF',
], text=True).strip().replace(':', '').lower()
assert rfc == ('3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf'
               '34007208d5b887185865')
for name, key_name in (('records', 'record_key'), ('inventory', 'inventory_key'), ('backup', 'backup_key')):
    actual = subprocess.check_output([
        'openssl', 'kdf', '-keylen', '32', '-kdfopt', 'digest:SHA256',
        '-kdfopt', 'hexkey:' + v['vault_key'], '-kdfopt', 'hexsalt:' + v['vault_id'],
        '-kdfopt', 'info:vigipastore/v2/' + name, 'HKDF',
    ], text=True).strip().replace(':', '').lower()
    assert actual == v[key_name], name

for key, nonce, aad, sealed, expected in (
    ('wrap_key', 'wrap_nonce', 'header', raw('wrapped'), 'vault_key'),
    ('record_key', 'record_nonce', 'record_aad', raw('ciphertext'), 'plaintext'),
    ('backup_key', 'backup_nonce', 'backup_prefix', raw('backup')[len(raw('backup_prefix')):], 'snapshot'),
):
    cipher = ChaCha20_Poly1305.new(key=raw(key), nonce=raw(nonce))
    cipher.update(raw(aad))
    assert cipher.decrypt_and_verify(sealed[:-16], sealed[-16:]) == raw(expected), key

# Reconstruct the complete serialized fixture from fixed inputs, independently
# of the generator. Encrypt with PyCryptodome rather than libsodium.
be = lambda n, size: n.to_bytes(size, 'big')
header = (b'VPGVLT02' + be(2, 2) + be(1, 2) * 3 + raw('vault_id') + raw('salt')
          + be(19456, 4) + be(2, 4) + be(1, 4) + raw('wrap_nonce') + bytes(12))
assert header == raw('header')
def seal(key, nonce, aad, plain):
    cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
    cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(plain)
    return ciphertext + tag
wrapped = seal(raw('wrap_key'), raw('wrap_nonce'), header, raw('vault_key'))
assert wrapped == raw('wrapped')
aad = b'VPGREC02' + raw('vault_id') + raw('record_id') + be(2, 2)
assert aad == raw('record_aad')
record = seal(raw('record_key'), raw('record_nonce'), aad, raw('plaintext'))
assert record == raw('ciphertext')
entry = raw('record_id') + raw('record_nonce') + be(len(record), 4) + record
manifest = b'VPGMAN02' + raw('vault_id') + be(1, 4) + raw('record_id') + hashlib.sha256(entry).digest()
assert manifest == raw('manifest')
tag = hmac.new(raw('inventory_key'), manifest, hashlib.sha256).digest()
assert tag == raw('tag')
snapshot = b'VPGSNP02' + be(len(manifest), 4) + manifest + tag + be(1, 4) + entry
assert snapshot == raw('snapshot')
prefix = (b'VPGBKP02' + be(len(header), 4) + header + be(len(wrapped), 4)
          + wrapped + raw('backup_nonce') + be(len(snapshot) + 16, 8))
assert prefix == raw('backup_prefix')
assert prefix + seal(raw('backup_key'), raw('backup_nonce'), prefix, snapshot) == raw('backup')

# Verify one-record inventory checks reject deletion, insertion and substitution.
# This is a fixture check, not the production parser or a complete adversarial test.
def inventory_matches(rows, inventory, signature):
    if not hmac.compare_digest(hmac.new(raw('inventory_key'), inventory, hashlib.sha256).digest(), signature):
        return False
    ordered = sorted(rows, key=lambda row: row[:16])
    candidate = b'VPGMAN02' + raw('vault_id') + be(len(ordered), 4)
    candidate += b''.join(row[:16] + hashlib.sha256(row).digest() for row in ordered)
    return hmac.compare_digest(candidate, inventory)

assert inventory_matches([entry], manifest, tag)
assert not inventory_matches([], manifest, tag)
assert not inventory_matches([entry, bytes([255]) * 16 + entry[16:]], manifest, tag)
assert not inventory_matches([entry[:-1] + bytes([entry[-1] ^ 1])], manifest, tag)
assert not inventory_matches([entry], manifest, bytes([tag[0] ^ 1]) + tag[1:])
# Fixed keys are ASCII, so Python key sorting matches JCS ordering for this
# limited fixture. This is not a general-purpose JCS implementation.
unicode_record = {'created_at': 0, 'modified_at': 1, 'login': 'café', 'notes': 'line\n"quoted"', 'password': '',
                  'tags': ['日本'], 'title': '🔐', 'website': ''}
canonical = json.dumps(unicode_record, ensure_ascii=False, sort_keys=True,
                       separators=(',', ':')).encode('utf-8')
expected = ('{"created_at":0,"login":"café","modified_at":1,"notes":"line\\n\\"quoted\\"","password":"",'
            '"tags":["日本"],"title":"🔐","website":""}').encode('utf-8')
assert canonical == expected
print('Independent full-format, HKDF and XChaCha20-Poly1305 cross-checks passed')
