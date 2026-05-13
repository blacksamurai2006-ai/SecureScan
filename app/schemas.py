from pydantic import BaseModel, EmailStr, HttpUrl
from typing import List, Optional, Any, Dict
from datetime import datetime


class UserCreate(BaseModel):
    email: EmailStr
    username: str
    password: str


class UserLogin(BaseModel):
    username: str
    password: str


class UserOut(BaseModel):
    id: int
    email: str
    username: str
    created_at: datetime

    class Config:
        from_attributes = True


class Token(BaseModel):
    access_token: str
    token_type: str


class TokenData(BaseModel):
    username: Optional[str] = None


class ScanRequest(BaseModel):
    url: str


class ScanReportOut(BaseModel):
    id: int
    url: str
    score: float
    issues: List[str]
    recommendations: List[str]
    raw_data: Dict[str, Any]
    created_at: datetime
    user_id: int

    class Config:
        from_attributes = True
