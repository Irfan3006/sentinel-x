from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.constants import RoleName
from app.core.security import (
    create_access_token,
    get_current_user,
    hash_password,
    require_roles,
    verify_password,
)
from app.database.session import get_db
from app.models.entities import Role, User
from app.schemas.auth import TokenResponse, UserLoginRequest, UserOut, UserRegisterRequest
from app.services.audit import log_audit_event

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


def _authenticate_user(db: Session, username: str, password: str) -> User:
    user = (
        db.query(User)
        .filter((User.username == username) | (User.email == username))
        .first()
    )
    if not user or not verify_password(password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is disabled",
        )
    return user


@router.post("/login", response_model=TokenResponse)
def login(
    request: Request,
    payload: UserLoginRequest,
    db: Session = Depends(get_db),
):
    settings = get_settings()
    user = _authenticate_user(db, payload.username, payload.password)
    user.last_login_at = datetime.now(timezone.utc)
    token = create_access_token({"sub": user.id, "username": user.username, "role": user.role.name})
    log_audit_event(
        db,
        action="USER_LOGIN",
        resource_type="user",
        resource_id=user.id,
        user_id=user.id,
        username=user.username,
        ip_address=request.client.host if request.client else None,
        commit=False,
    )
    db.commit()
    db.refresh(user)
    return TokenResponse(
        access_token=token,
        expires_in_minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES,
        user=UserOut.model_validate(user),
    )


@router.post("/token", response_model=TokenResponse, include_in_schema=False)
def login_oauth2_form(
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
):
    settings = get_settings()
    user = _authenticate_user(db, form_data.username, form_data.password)
    user.last_login_at = datetime.now(timezone.utc)
    token = create_access_token({"sub": user.id, "username": user.username, "role": user.role.name})
    db.commit()
    db.refresh(user)
    return TokenResponse(
        access_token=token,
        expires_in_minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES,
        user=UserOut.model_validate(user),
    )


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def register(
    request: Request,
    payload: UserRegisterRequest,
    db: Session = Depends(get_db),
):
    if db.query(User).filter(User.username == payload.username).first():
        raise HTTPException(status_code=400, detail="Username is already taken")
    if db.query(User).filter(User.email == payload.email).first():
        raise HTTPException(status_code=400, detail="Email is already registered")

    # Public registration assigns lowest-privilege analyst/viewer role (viewer by default, or analyst)
    default_role = db.query(Role).filter(Role.name == RoleName.ANALYST.value).first()
    if not default_role:
        default_role = db.query(Role).filter(Role.name == RoleName.VIEWER.value).first()
    if not default_role:
        raise HTTPException(status_code=500, detail="Default user role not initialized")

    user = User(
        username=payload.username,
        email=payload.email,
        full_name=payload.full_name or payload.username,
        hashed_password=hash_password(payload.password),
        role_id=default_role.id,
        is_active=True,
    )
    db.add(user)
    db.flush()
    log_audit_event(
        db,
        action="USER_REGISTER",
        resource_type="user",
        resource_id=user.id,
        user_id=user.id,
        username=user.username,
        ip_address=request.client.host if request.client else None,
        details={"assigned_role": default_role.name},
        commit=False,
    )
    db.commit()
    db.refresh(user)
    return UserOut.model_validate(user)


@router.get("/me", response_model=UserOut)
def get_me(current_user: User = Depends(get_current_user)):
    return UserOut.model_validate(current_user)


@router.get("/users", response_model=list[UserOut])
def list_users(
    db: Session = Depends(get_db),
    _: User = Depends(require_roles(RoleName.ADMIN.value)),
):
    users = db.query(User).order_by(User.created_at.desc()).all()
    return [UserOut.model_validate(u) for u in users]
