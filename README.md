# Audit repository

This repository contains the deployed agent, backend API, and frontend UI for the audit platform.
The main project documentation and run instructions live in `brain/README.md`.

## Important notes

- `brain/backend/audit_database.db` is a local development database file and must not be committed to version control.
- Configure secrets via environment variables instead of hardcoded values.
- Only run scanning tools against systems you are authorized to test. Follow all applicable laws, policies, and approvals.

## Getting started

1. Read the detailed setup instructions in `brain/README.md`.
2. Initialize the backend database using the built-in helper in `brain/backend/database.py`.
3. Set required environment variables before running the backend.

## Required environment variables

- `JWT_SECRET_KEY` — the backend JWT signing secret.
- `JWT_ALGORITHM` — optional, defaults to `HS256`.
- `ACCESS_TOKEN_EXPIRE_MINUTES` — optional, defaults to `30`.
- `REFRESH_TOKEN_EXPIRE_DAYS` — optional, defaults to `7`.
- `BRAIN_IP` — optional, used by the agent to locate the backend.

## Links

- Main project docs: `brain/README.md`
- Backend: `brain/backend/`
- Frontend: `brain/frontend/`
- Agent: `agent/`
