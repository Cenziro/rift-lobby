"""Security primitives for the future application; no database or HTTP server."""
import os
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.fernet import Fernet

# Parameters may be tuned against the deployment server's memory and capacity.
_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)


def hash_password(password: str) -> str:
    if not isinstance(password, str) or not password:
        raise ValueError('Password must not be empty')
    return _hasher.hash(password)


def verify_password(encoded_hash: str, password: str) -> bool:
    try:
        return _hasher.verify(encoded_hash, password)
    except (VerifyMismatchError, InvalidHashError, VerificationError, TypeError):
        return False


def password_needs_rehash(encoded_hash: str) -> bool:
    return _hasher.check_needs_rehash(encoded_hash)


def _discord_cipher() -> Fernet:
    key = os.environ.get('RIFT_DISCORD_ENCRYPTION_KEY')
    if not key:
        raise RuntimeError('RIFT_DISCORD_ENCRYPTION_KEY is required')
    try:
        return Fernet(key.encode('ascii'))
    except (ValueError, UnicodeEncodeError) as e:
        raise RuntimeError('Invalid Discord encryption key') from e


def encrypt_discord(value: str) -> str:
    if not isinstance(value, str):
        raise TypeError('Discord value must be a string')
    return _discord_cipher().encrypt(value.encode('utf-8')).decode('ascii')


def decrypt_discord(token: str) -> str:
    return _discord_cipher().decrypt(token.encode('ascii')).decode('utf-8')
