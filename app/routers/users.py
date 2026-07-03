from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from app.database import get_db
from app.schemas.schemas import UserOut, UserUpdate, PasswordChange, LoginHistoryOut
from app.crud.crud import update_user, change_password, deactivate_user
from app.utils.dependencies import get_current_user
from app.models.models import User, LoginHistory
from typing import List

router = APIRouter(prefix="/users", tags=["Users"])


@router.get("/me", response_model=UserOut, summary="Get current user profile")
def get_profile(current_user: User = Depends(get_current_user)):
    """Return the authenticated user's profile."""
    return current_user


@router.patch("/me", response_model=UserOut, summary="Update profile")
def update_profile(data: UserUpdate, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    """Update email or full name."""
    return update_user(db, current_user, data)


@router.post("/me/change-password", summary="Change password")
def change_pwd(data: PasswordChange, db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    """Change the authenticated user's password."""
    change_password(db, current_user, data.current_password, data.new_password)
    return {"message": "Password changed successfully"}


@router.delete("/me", summary="Deactivate account")
def deactivate(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    """Deactivate the authenticated user's account."""
    deactivate_user(db, current_user)
    return {"message": "Account deactivated"}


@router.get("/me/login-history", response_model=List[LoginHistoryOut], summary="View login history")
def login_history(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    """Return the last 20 login attempts for the current user."""
    return (
        db.query(LoginHistory)
        .filter(LoginHistory.user_id == current_user.id)
        .order_by(LoginHistory.timestamp.desc())
        .limit(20)
        .all()
    )
