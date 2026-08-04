"""
Authentication API endpoints for user login, registration, and token management
"""
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlmodel import Session, select
from pydantic import BaseModel, EmailStr, Field
from typing import Optional
from datetime import timedelta
from sqlalchemy import text

from database import get_session
from models.db import User
from auth_utils import (
    verify_password,
    get_password_hash,
    create_access_token,
    create_refresh_token,
    decode_token,
    Token,
    ACCESS_TOKEN_EXPIRE_MINUTES
)

router = APIRouter()
security = HTTPBearer()
optional_security = HTTPBearer(auto_error=False)
VALID_ROLES = {"admin", "auditor", "viewer"}


class UserCreate(BaseModel):
    username: str
    email: EmailStr
    password: str = Field(..., min_length=6, max_length=72)
    role: str = "viewer"


class UserLogin(BaseModel):
    username: str
    password: str


class UserResponse(BaseModel):
    id: int
    username: str
    email: str
    role: str
    is_active: bool


def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    session: Session = Depends(get_session)
) -> User:
    """Dependency to get the current authenticated user"""
    token = credentials.credentials
    token_data = decode_token(token, expected_type="access")
    
    if token_data is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    user = session.exec(select(User).where(User.username == token_data.username)).first()
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    
    if not user.is_active:
        raise HTTPException(status_code=400, detail="Inactive user")
    
    return user


def require_roles(*roles: str):
    """Return a dependency that requires an active user with one of the given roles."""
    def check_role(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in roles:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions")
        return current_user
    return check_role


@router.post("/auth/register", response_model=UserResponse)
def register_user(
    user_data: UserCreate,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(optional_security),
    session: Session = Depends(get_session),
):
    """Register a new user"""
    # Validate role early so invalid roles consistently return 422 before auth checks
    if user_data.role not in VALID_ROLES:
        raise HTTPException(status_code=422, detail="Invalid role")

    # Serialize bootstrap provisioning of the very first user to avoid race conditions
    # Acquire a FOR UPDATE lock on the users table inside a transaction so only one
    # request can observe an empty table and create the bootstrap admin.
    with session.begin():
        if getattr(session.bind.dialect, "supports_for_update", False):
            existing_users = session.exec(select(User).with_for_update()).first()
        elif session.bind.dialect.name == "sqlite":
            session.exec(text("BEGIN IMMEDIATE"))
            existing_users = session.exec(select(User)).first()
        else:
            existing_users = session.exec(select(User)).first()

        if existing_users:
            # Normal flow: require admin authentication to create additional users
            if not credentials:
                raise HTTPException(status_code=401, detail="Administrator authentication is required to create users")
            token_data = decode_token(credentials.credentials, expected_type="access")
            admin = session.exec(select(User).where(User.username == (token_data.username if token_data else None))).first()
            if not admin or not admin.is_active or admin.role != "admin":
                raise HTTPException(status_code=403, detail="Administrator role is required to create users")

        existing_user = session.exec(select(User).where(User.username == user_data.username)).first()
        if existing_user:
            raise HTTPException(status_code=400, detail="Username already registered")

        existing_email = session.exec(select(User).where(User.email == user_data.email)).first()
        if existing_email:
            raise HTTPException(status_code=400, detail="Email already registered")

        # Create new user
        hashed_password = get_password_hash(user_data.password)
        new_user = User(
            username=user_data.username,
            email=user_data.email,
            hashed_password=hashed_password,
            # The very first account is the bootstrap administrator; later roles are admin-controlled.
            role="admin" if not existing_users else user_data.role
        )

        session.add(new_user)
        session.flush()
        session.refresh(new_user)

    return new_user


@router.post("/auth/login", response_model=Token)
def login(user_data: UserLogin, session: Session = Depends(get_session)):
    """Authenticate user and return JWT tokens"""
    user = session.exec(select(User).where(User.username == user_data.username)).first()
    
    if not user or not verify_password(user_data.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    if not user.is_active:
        raise HTTPException(status_code=400, detail="Inactive user")
    
    # Create tokens
    access_token = create_access_token(
        data={"sub": user.username, "role": user.role},
        expires_delta=timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    refresh_token = create_refresh_token(data={"sub": user.username, "role": user.role})
    
    # Update last login
    from datetime import datetime
    user.last_login = datetime.utcnow()
    session.add(user)
    session.commit()
    
    return Token(
        access_token=access_token,
        token_type="bearer",
        refresh_token=refresh_token
    )


@router.post("/auth/refresh", response_model=Token)
def refresh_token(credentials: HTTPAuthorizationCredentials = Depends(security), session: Session = Depends(get_session)):
    """Refresh access token using refresh token"""
    token = credentials.credentials
    token_data = decode_token(token, expected_type="refresh")
    
    if token_data is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token"
        )
    from jose import jwt, JWTError
    from auth_utils import SECRET_KEY, ALGORITHM
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except JWTError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token")
    if payload.get("type") != "refresh":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="A refresh token is required")
    user = session.exec(select(User).where(User.username == token_data.username)).first()
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User is not active")
    
    # Create new access token
    access_token = create_access_token(
        data={"sub": user.username, "role": user.role},
        expires_delta=timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    
    return Token(access_token=access_token, token_type="bearer")


@router.get("/auth/me", response_model=UserResponse)
def get_me(current_user: User = Depends(get_current_user)):
    """Get current user information"""
    return current_user


@router.post("/auth/logout")
def logout():
    """Logout user (client should discard tokens)"""
    return {"message": "Successfully logged out"}
