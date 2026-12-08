"""Generate version 2 reference data. Fixed values are exclusively for tests.

Requires PyNaCl 1.6.2 and argon2-cffi 25.1.0; output is not production code.
"""
import hashlib
import hmac
import json
import struct

from argon2.low_level import Type, hash_secret_raw
from nacl import bindings, pwhash
from nacl.exceptions import CryptoError

if not __debug__:
    raise RuntimeError('Reference checks require assertions; do not use python -O')


def u16(value): return struct.pack('>H', value)
def u32(value): return struct.pack('>I', value)
def u64(value): return struct.pack('>Q', value)
def hkdf(key, salt, info):
    prk = hmac.new(salt, key, hashlib.sha256).digest()
    return hmac.new(prk, info + b'\x01', hashlib.sha256).digest()


password = b'example master password'
vault_id = bytes(range(16))
salt = bytes(range(16, 32))
vault_key = bytes(range(32, 64))
wrap_nonce = bytes(range(64, 88))
record_id = bytes(range(88, 104))
record_nonce = bytes(range(104, 128))
backup_nonce = bytes(range(128, 152))
memory, iterations, lanes = 19456, 2, 1
header = (b'VPGVLT02' + u16(2) + u16(1) * 3 + vault_id + salt + u32(memory)
          + u32(iterations) + u32(lanes) + wrap_nonce + bytes(12))
wrap_key = hash_secret_raw(password, salt, iterations, memory, lanes, 32, Type.ID, 19)
assert wrap_key == pwhash.argon2id.kdf(32, password, salt, opslimit=iterations,
                                       memlimit=memory * 1024)
encrypt = bindings.crypto_aead_xchacha20poly1305_ietf_encrypt
decrypt = bindings.crypto_aead_xchacha20poly1305_ietf_decrypt
wrapped = encrypt(vault_key, header, wrap_nonce, wrap_key)
record_key = hkdf(vault_key, vault_id, b'vigipastore/v2/records')
inventory_key = hkdf(vault_key, vault_id, b'vigipastore/v2/inventory')
backup_key = hkdf(vault_key, vault_id, b'vigipastore/v2/backup')
plaintext = b'{"created_at":1700000000000,"login":"","modified_at":1700000000123,"notes":"","password":"","tags":[],"title":"Example","website":""}'
record_aad = b'VPGREC02' + vault_id + record_id + u16(2)
ciphertext = encrypt(plaintext, record_aad, record_nonce, record_key)
entry = record_id + record_nonce + u32(len(ciphertext)) + ciphertext
manifest = b'VPGMAN02' + vault_id + u32(1) + record_id + hashlib.sha256(entry).digest()
tag = hmac.new(inventory_key, manifest, hashlib.sha256).digest()
snapshot = b'VPGSNP02' + u32(len(manifest)) + manifest + tag + u32(1) + entry
backup_prefix = (b'VPGBKP02' + u32(len(header)) + header + u32(len(wrapped))
                 + wrapped + backup_nonce + u64(len(snapshot) + 16))
backup = backup_prefix + encrypt(snapshot, backup_prefix, backup_nonce, backup_key)
assert decrypt(wrapped, header, wrap_nonce, wrap_key) == vault_key
assert decrypt(ciphertext, record_aad, record_nonce, record_key) == plaintext
assert decrypt(backup[len(backup_prefix):], backup_prefix, backup_nonce, backup_key) == snapshot
for changed, associated, nonce, key in (
    (bytes([wrapped[0] ^ 1]) + wrapped[1:], header, wrap_nonce, wrap_key),
    (ciphertext, record_aad[:-1] + bytes([record_aad[-1] ^ 1]), record_nonce, record_key),
    (backup[len(backup_prefix):], backup_prefix[:-1] + bytes([backup_prefix[-1] ^ 1]), backup_nonce, backup_key),
):
    try:
        decrypt(changed, associated, nonce, key)
    except CryptoError:
        pass
    else:
        raise AssertionError('tampered ciphertext or associated data accepted')
values = locals()
names = ('password','vault_id','salt','vault_key','wrap_nonce','record_id','record_nonce',
         'backup_nonce','header','wrap_key','wrapped','record_key','inventory_key','backup_key',
         'plaintext','record_aad','ciphertext','manifest','tag','snapshot','backup_prefix','backup')
print(json.dumps({name: values[name].hex() for name in names}, indent=2, sort_keys=True))
