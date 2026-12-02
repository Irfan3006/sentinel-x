from datetime import datetime
from typing import Optional
from pydantic import BaseModel, EmailStr, Field


class UserRegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    full_name: str = Field(default="", max_length=120)


class UserLoginRequest(BaseModel):
    username: str
    password: str


class RoleOut(BaseModel):
    id: str
    name: str
    description: str

    model_config = {"from_attributes": True}


class UserOut(BaseModel):
    id: str
    username: str
    email: str
    full_name: str
    is_active: bool
    role: RoleOut
    last_login_at: Optional[datetime] = None
    created_at: datetime

    model_config = {"from_attributes": True}


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in_minutes: int
    user: UserOut
