"""Encryption helpers for secrets persisted by the backend."""
import os
from cryptography.fernet import Fernet, InvalidToken

# Cache a validated Fernet instance initialized from VAULT_ENCRYPTION_KEY.
_FERNET: Fernet | None = None


def _init_fernet() -> None:
    global _FERNET
    if _FERNET is not None:
        return
    key = os.getenv("VAULT_ENCRYPTION_KEY")
    if not key:
        raise RuntimeError("VAULT_ENCRYPTION_KEY must be configured")
    try:
        _FERNET = Fernet(key.encode())
    except (ValueError, TypeError) as exc:
        raise RuntimeError("VAULT_ENCRYPTION_KEY must be a valid Fernet key") from exc


def _fernet() -> Fernet:
    if _FERNET is None:
        _init_fernet()
    return _FERNET


def encrypt_secret(value: str | None) -> str | None:
    return _fernet().encrypt(value.encode()).decode() if value is not None else None


def decrypt_secret(value: str | None) -> str | None:
    if value is None:
        return None
    try:
        return _fernet().decrypt(value.encode()).decode()
    except InvalidToken:
        # Rollout-safe behavior: treat the stored value as plaintext if it cannot
        # be decrypted with the current Fernet key. This supports one-time
        # migrations where existing entries were stored as plaintext.
        return value


def credential_for_use(credential):
    """Return an in-memory credential with decrypted secret fields."""
    return credential.model_copy(update={
        "password": decrypt_secret(credential.password),
        "private_key": decrypt_secret(credential.private_key),
    })
