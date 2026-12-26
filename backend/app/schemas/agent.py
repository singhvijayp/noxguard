from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    enrollment_token: str = Field(min_length=20, max_length=128)
    hostname: str = Field(min_length=1, max_length=255, pattern=r"^[A-Za-z0-9._-]+$")
    operating_system: Literal["windows", "linux"]
    agent_version: str = Field(min_length=1, max_length=32)


class RegisterResponse(BaseModel):
    agent_id: str
    api_key: str


class HeartbeatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    agent_version: str = Field(min_length=1, max_length=32)
