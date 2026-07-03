from fastapi import APIRouter, Depends
from app.utils.dependencies import require_roles
from app.models.models import User

router = APIRouter(prefix="/admin", tags=["Admin"])


@router.get("/dashboard", summary="Admin dashboard (Admin only)")
def admin_dashboard(current_user: User = Depends(require_roles("admin"))):
    return {"message": f"Welcome Admin {current_user.full_name}"}


@router.get("/reports", summary="Reports (Admin or Manager)")
def reports(current_user: User = Depends(require_roles("admin", "manager"))):
    return {"message": f"Reports for {current_user.full_name}"}


@router.get("/tasks", summary="Tasks (All roles)")
def tasks(current_user: User = Depends(require_roles("admin", "manager", "employee"))):
    return {"message": f"Tasks for {current_user.full_name}"}
