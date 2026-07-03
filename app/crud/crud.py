from datetime import datetime, timedelta, timezone
from typing import Optional
from sqlalchemy.orm import Session
from app.models.models import User, Role, RefreshToken, LoginHistory, RoleEnum
from app.utils.hashing import hash_password, verify_password
from app.utils.jwt import create_access_token, create_refresh_token
from app.schemas.schemas import UserRegister, UserUpdate
from app.config import get_settings
from fastapi import HTTPException, status

settings = get_settings()


def get_user_by_email(db: Session, email: str) -> Optional[User]:
    return db.query(User).filter(User.email == email).first()


def get_user_by_id(db: Session, user_id: int) -> Optional[User]:
    return db.get(User, user_id)


def create_user(db: Session, data: UserRegister) -> User:
    if get_user_by_email(db, data.email):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email already registered")

    role = db.query(Role).filter(Role.name == RoleEnum.employee).first()
    user = User(
        email=data.email,
        full_name=data.full_name,
        hashed_password=hash_password(data.password),
    )
    if role:
        user.roles.append(role)
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def authenticate_user(db: Session, email: str, password: str, ip: str) -> tuple[User, str, str]:
    user = get_user_by_email(db, email)

    def _record(success: bool):
        if user:
            db.add(LoginHistory(user_id=user.id, ip_address=ip, success=success))
            db.commit()

    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    # Account lock check
    if user.locked_until and user.locked_until > datetime.now(timezone.utc):
        raise HTTPException(status_code=status.HTTP_423_LOCKED, detail="Account locked. Try again later.")

    if not verify_password(password, user.hashed_password):
        user.failed_login_attempts += 1
        if user.failed_login_attempts >= settings.MAX_LOGIN_ATTEMPTS:
            user.locked_until = datetime.now(timezone.utc) + timedelta(minutes=settings.ACCOUNT_LOCK_MINUTES)
        db.commit()
        _record(False)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account deactivated")

    user.failed_login_attempts = 0
    user.locked_until = None
    db.commit()
    _record(True)

    roles = [r.name.value for r in user.roles]
    access_token = create_access_token(user.id, roles)
    refresh_token_str = create_refresh_token(user.id)

    expires_at = datetime.now(timezone.utc) + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    db.add(RefreshToken(token=refresh_token_str, user_id=user.id, expires_at=expires_at))
    db.commit()

    return user, access_token, refresh_token_str


def update_user(db: Session, user: User, data: UserUpdate) -> User:
    if data.email and data.email != user.email:
        if get_user_by_email(db, data.email):
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email already in use")
        user.email = data.email
    if data.full_name:
        user.full_name = data.full_name
    db.commit()
    db.refresh(user)
    return user


def change_password(db: Session, user: User, current_password: str, new_password: str) -> None:
    if not verify_password(current_password, user.hashed_password):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Current password is incorrect")
    user.hashed_password = hash_password(new_password)
    db.commit()


def deactivate_user(db: Session, user: User) -> None:
    user.is_active = False
    db.query(RefreshToken).filter(RefreshToken.user_id == user.id).update({"revoked": True})
    db.commit()


def revoke_refresh_token(db: Session, token_str: str) -> None:
    token = db.query(RefreshToken).filter(RefreshToken.token == token_str).first()
    if token:
        token.revoked = True
        db.commit()


def rotate_refresh_token(db: Session, token_str: str) -> tuple[str, str]:
    from app.utils.jwt import decode_refresh_token
    payload = decode_refresh_token(token_str)
    if not payload:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token")

    stored = db.query(RefreshToken).filter(RefreshToken.token == token_str).first()
    # SQLite stores naive datetimes; treat them as UTC for comparison
    expires_at = stored.expires_at if stored and stored.expires_at.tzinfo else (
        stored.expires_at.replace(tzinfo=timezone.utc) if stored else None
    )
    if not stored or stored.revoked or expires_at < datetime.now(timezone.utc):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token expired or revoked")

    user = db.get(User, int(payload["sub"]))
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found or inactive")

    stored.revoked = True
    roles = [r.name.value for r in user.roles]
    new_access = create_access_token(user.id, roles)
    new_refresh = create_refresh_token(user.id)
    expires_at = datetime.now(timezone.utc) + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    db.add(RefreshToken(token=new_refresh, user_id=user.id, expires_at=expires_at))
    db.commit()
    return new_access, new_refresh
