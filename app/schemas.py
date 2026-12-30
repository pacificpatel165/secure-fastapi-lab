"""Request and response shapes. Unknown fields are rejected (stops mass assignment)."""
from pydantic import BaseModel, ConfigDict, Field


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Credentials(Strict):
    username: str = Field(min_length=3, max_length=32, pattern=r"^[a-z0-9_]+$")
    password: str = Field(min_length=12, max_length=128)


class NoteIn(Strict):
    title: str = Field(min_length=1, max_length=100)
    body: str = Field(max_length=4000)


class NoteOut(BaseModel):
    id: int
    title: str
    body: str


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"
