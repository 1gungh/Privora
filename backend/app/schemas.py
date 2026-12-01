from pydantic import BaseModel, Field


class RegisterIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    email: str = Field(max_length=254)
    password: str = Field(min_length=8, max_length=128)


class LoginIn(BaseModel):
    email: str
    password: str


class ProtectIn(BaseModel):
    selected_ids: list[int] = []
    propagate: bool = True
    protect_all: bool = False
    require_custodian_approval: bool = False
    recovery_passphrase: str | None = Field(default=None, max_length=128)


class RestoreIn(BaseModel):
    text: str = Field(max_length=300_000)
    shares: list[str] = []
    recovery_passphrase: str | None = Field(default=None, max_length=128)
    recovery_request_id: str | None = None
    include_server_share: bool = True


class VerifyShareIn(BaseModel):
    share: str = Field(min_length=8, max_length=500)


class RecoveryIn(BaseModel):
    document_id: str
    reason: str = Field(min_length=10, max_length=500)


class DecideIn(BaseModel):
    approve: bool
    note: str = Field(default="", max_length=500)


class UserPatch(BaseModel):
    is_active: bool | None = None
    role: str | None = None


class RuleIn(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    pattern: str = Field(min_length=2, max_length=200)
    risk: str = "HIGH"
    enabled: bool = True
