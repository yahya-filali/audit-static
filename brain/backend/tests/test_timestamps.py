import os
import pathlib
import sys
import time
from datetime import datetime, timedelta
from jose import jwt

backend_dir = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(backend_dir))

from core.time_utils import utc_now
from auth_utils import (
    create_access_token,
    create_refresh_token,
    SECRET_KEY,
    ALGORITHM,
    ACCESS_TOKEN_EXPIRE_MINUTES,
    REFRESH_TOKEN_EXPIRE_DAYS,
)


def test_utc_now_returns_naive_utc():
    now = utc_now()
    assert now.tzinfo is None
    delta = datetime.utcnow() - now
    assert abs(delta.total_seconds()) < 2


def test_jwt_access_token_expires_after_configured_minutes():
    token = create_access_token({"sub": "test-user", "role": "viewer"})
    payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    assert payload.get("sub") == "test-user"
    assert payload.get("type") == "access"
    assert isinstance(payload.get("exp"), int)

    now_ts = int(time.time())
    expiry_delta = payload["exp"] - now_ts
    assert expiry_delta >= ACCESS_TOKEN_EXPIRE_MINUTES * 60 - 5
    assert expiry_delta <= ACCESS_TOKEN_EXPIRE_MINUTES * 60 + 10


def test_jwt_refresh_token_expires_after_configured_days():
    token = create_refresh_token({"sub": "test-user", "role": "viewer"})
    payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    assert payload.get("sub") == "test-user"
    assert payload.get("type") == "refresh"
    assert isinstance(payload.get("exp"), int)

    now_ts = int(time.time())
    expiry_delta = payload["exp"] - now_ts
    assert expiry_delta >= REFRESH_TOKEN_EXPIRE_DAYS * 24 * 60 * 60 - 5
    assert expiry_delta <= REFRESH_TOKEN_EXPIRE_DAYS * 24 * 60 * 60 + 10
