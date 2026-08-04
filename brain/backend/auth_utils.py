"""
Authentication utilities for JWT token generation and password hashing
"""
import os
import bcrypt
import logging

logger = logging.getLogger(__name__)
from datetime import timedelta
from typing import Optional
from core.time_utils import utc_now
from jose import JWTError, jwt
from pydantic import BaseModel


def _get_positive_int_setting(name: str, default: str) -> int:
    """Read a required positive-integer configuration setting."""
    try:
        value = int(os.getenv(name, default))
    except (TypeError, ValueError):
        raise RuntimeError(f"Invalid configuration: {name} must be a positive integer.") from None
    if value <= 0:
        raise RuntimeError(f"Invalid configuration: {name} must be a positive integer.")
    return value


# Security configuration
SECRET_KEY = os.getenv("JWT_SECRET_KEY")
INVALID_SECRET_PLACEHOLDERS = {
    "your-secret-key-change-this-in-production",
    "replace-me-with-a-secure-random-key",
}
if not SECRET_KEY or SECRET_KEY in INVALID_SECRET_PLACEHOLDERS:
    raise RuntimeError(
        "JWT_SECRET_KEY must be configured and must not use the default placeholder value."
    )
ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")
# Validate algorithm at startup: allow only HMAC-based HS256/HS384/HS512
_ALLOWED_JWT_ALGORITHMS = {"HS256", "HS384", "HS512"}
if ALGORITHM not in _ALLOWED_JWT_ALGORITHMS:
    raise RuntimeError(f"Invalid JWT_ALGORITHM configured: {ALGORITHM}. Only HMAC algorithms are allowed: {', '.join(sorted(_ALLOWED_JWT_ALGORITHMS))}")
ACCESS_TOKEN_EXPIRE_MINUTES = _get_positive_int_setting("ACCESS_TOKEN_EXPIRE_MINUTES", "30")
REFRESH_TOKEN_EXPIRE_DAYS = _get_positive_int_setting("REFRESH_TOKEN_EXPIRE_DAYS", "7")

# Password hashing configuration (using bcrypt directly)


class Token(BaseModel):
    access_token: str
    token_type: str
    refresh_token: Optional[str] = None


class TokenData(BaseModel):
    username: Optional[str] = None
    role: Optional[str] = None


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plain password against a hashed password"""
    try:
        return bcrypt.checkpw(plain_password.encode('utf-8'), hashed_password.encode('utf-8'))
    except ValueError as e:
        logger.warning("Bcrypt verification failed: %s", e)
        return False


def get_password_hash(password: str) -> str:
    """Hash a password for storage"""
    # bcrypt salt is included in the resulting hash string
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    """Create a JWT access token"""
    to_encode = data.copy()
    if expires_delta:
        expire = utc_now() + expires_delta
    else:
        expire = utc_now() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    
    to_encode.update({"exp": expire, "type": "access"})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt


def create_refresh_token(data: dict) -> str:
    """Create a JWT refresh token"""
    to_encode = data.copy()
    expire = utc_now() + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)
    to_encode.update({"exp": expire, "type": "refresh"})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt


def decode_token(token: str, expected_type: Optional[str] = None) -> Optional[TokenData]:
    """Decode and validate a JWT token"""
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        role: str = payload.get("role")
        token_type = payload.get("type")
        if username is None or token_type not in {"access", "refresh"} or (expected_type and token_type != expected_type):
            return None
        return TokenData(username=username, role=role)
    except JWTError:
        return None
