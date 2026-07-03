from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session
from app.database import get_db
from app.schemas.schemas import UserRegister, UserLogin, Token, RefreshRequest
from app.crud.crud import create_user, authenticate_user, revoke_refresh_token, rotate_refresh_token
from app.utils.dependencies import get_current_user
from app.models.models import User

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/register", response_model=dict, status_code=201, summary="Register a new user")
def register(data: UserRegister, db: Session = Depends(get_db)):
    """Register a new user with email, full name, and a strong password."""
    user = create_user(db, data)
    return {"message": "User registered successfully", "user_id": user.id}


@router.post("/login", response_model=Token, summary="Login and receive JWT tokens")
def login(data: UserLogin, request: Request, db: Session = Depends(get_db)):
    """Authenticate user and return access + refresh tokens."""
    ip = request.client.host if request.client else "unknown"
    _, access_token, refresh_token = authenticate_user(db, data.email, data.password, ip)
    return Token(access_token=access_token, refresh_token=refresh_token)


@router.post("/refresh", response_model=Token, summary="Refresh access token")
def refresh(data: RefreshRequest, db: Session = Depends(get_db)):
    """Exchange a valid refresh token for a new token pair."""
    access_token, refresh_token = rotate_refresh_token(db, data.refresh_token)
    return Token(access_token=access_token, refresh_token=refresh_token)


@router.post("/logout", summary="Logout and revoke refresh token")
def logout(data: RefreshRequest, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    """Revoke the provided refresh token."""
    revoke_refresh_token(db, data.refresh_token)
    return {"message": "Logged out successfully"}
