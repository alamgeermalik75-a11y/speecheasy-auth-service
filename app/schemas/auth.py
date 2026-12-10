from typing import Optional, Dict, Any
from pydantic import BaseModel, EmailStr, Field, field_validator

from app.core.field_rules import (
    CHILD_NAME_MAX,
    PARENT_NAME_MAX,
    check_password,
    clean_gmail,
    clean_name,
    clean_phone,
)


class PatientRegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=8, description="Minimum 8 characters with at least 1 letter and 1 number")
    parent_name: str = Field(..., min_length=2, description="Parent's full name, minimum 2 characters")
    child_name: Optional[str] = Field(None, min_length=2, description="Child's full name")
    phone: Optional[str] = Field(None, description="Contact phone number")

    @field_validator("email", mode="before")
    @classmethod
    def validate_gmail(cls, v: str) -> str:
        # New accounts: Gmail only (login still accepts older addresses).
        return clean_gmail(str(v or ""))

    @field_validator("password")
    @classmethod
    def validate_password_strength(cls, v: str) -> str:
        return check_password(v)

    @field_validator("parent_name")
    @classmethod
    def validate_parent_name(cls, v: str) -> str:
        return clean_name(v, "Parent's name", PARENT_NAME_MAX)

    @field_validator("child_name")
    @classmethod
    def validate_child_name(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        return clean_name(v, "Child's name", CHILD_NAME_MAX)

    @field_validator("phone")
    @classmethod
    def validate_phone(cls, v: Optional[str]) -> Optional[str]:
        # Optional: empty means "not given"; otherwise a valid mobile number.
        if v is None or not v.strip():
            return None
        return clean_phone(v)


class PatientRegisterResponse(BaseModel):
    user_id: str
    email: str
    role: str = "patient"
    is_verified: bool = False
    message: str


class VerifyEmailRequest(BaseModel):
    token: str = Field(..., min_length=1, description="Email verification token received via email")


class ResendVerificationRequest(BaseModel):
    email: EmailStr


class LoginRequest(BaseModel):
    email: EmailStr
    password: str
    client_type: Optional[str] = Field("patient", description="Client identifier to prevent cross-app logins")


class GoogleAuthRequest(BaseModel):
    id_token: str = Field(..., min_length=1, description="Google OAuth ID Token obtained from Google Sign-In SDK")


class UserData(BaseModel):
    id: str
    email: str
    role: str = "patient"
    is_verified: bool
    auth_provider: str
    has_password: bool = False


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int = 1800 # 30 minutes in seconds
    user: UserData


class VerifyEmailResponse(BaseModel):
    message: str = "Email verified successfully."
    access_token: Optional[str] = None
    refresh_token: Optional[str] = None
    token_type: Optional[str] = "bearer"
    expires_in: Optional[int] = 1800
    user: Optional[UserData] = None


class GoogleAuthResponse(BaseModel):
    access_token: Optional[str] = None
    refresh_token: Optional[str] = None
    token_type: Optional[str] = "bearer"
    expires_in: Optional[int] = 1800
    is_verified: bool
    verification_required: bool = False
    message: str
    email: str
    user: Optional[UserData] = None


class RefreshTokenRequest(BaseModel):
    refresh_token: str = Field(..., min_length=1, description="Cryptographic refresh token")


class LogoutRequest(BaseModel):
    refresh_token: Optional[str] = Field(None, description="Optional refresh token to revoke")


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ResetPasswordRequest(BaseModel):
    token: str = Field(..., min_length=1, description="Password reset token")
    new_password: str = Field(..., min_length=8, description="Minimum 8 characters with at least 1 letter and 1 number")

    @field_validator("new_password")
    @classmethod
    def validate_new_password(cls, v: str) -> str:
        return check_password(v)


class UserResponse(BaseModel):
    id: str
    email: str
    role: str
    auth_provider: str
    is_verified: bool
    is_active: bool
    has_password: bool = False
    created_at: Optional[str] = None


class SetPasswordRequest(BaseModel):
    new_password: str = Field(..., min_length=8, description="Minimum 8 characters with at least 1 letter and 1 number")

    @field_validator("new_password")
    @classmethod
    def validate_new_password(cls, v: str) -> str:
        return check_password(v)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=1, description="Current password")
    new_password: str = Field(..., min_length=8, description="Minimum 8 characters with at least 1 letter and 1 number")

    @field_validator("new_password")
    @classmethod
    def validate_new_password(cls, v: str) -> str:
        return check_password(v)
