from datetime import datetime, timezone


def utc_now() -> datetime:
    """Return a naive datetime representing the current UTC time."""
    return datetime.now(timezone.utc).replace(tzinfo=None)
