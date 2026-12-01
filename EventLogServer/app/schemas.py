"""Request / response shapes (validated by FastAPI + pydantic)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field

Level = Literal["Critical", "Error", "Warning", "Information"]
Category = Literal["Application", "System", "Security", "Network"]


# ------------------------------------------------------------------ agent -> server
class RegisterRequest(BaseModel):
    enrollment_token: str = Field(min_length=8, max_length=128)
    hostname: str = Field(max_length=255)
    platform: str = Field(max_length=32)
    os_name: str = Field(default="", max_length=255)
    ip_address: str = Field(default="", max_length=64)
    mac_address: str = Field(default="", max_length=32)
    agent_version: str = Field(default="", max_length=32)
    is_admin: bool = False
    device_info: Dict[str, Any] = Field(default_factory=dict)


class RegisterResponse(BaseModel):
    agent_id: str
    api_key: str
    upload_interval: int


class EventIn(BaseModel):
    record_key: str = Field(min_length=1, max_length=64)
    timestamp: datetime
    level: Level
    category: Category
    source: str = Field(default="", max_length=255)
    code: str = Field(default="", max_length=64)
    description: str = Field(default="", max_length=32000)
    log_name: str = Field(default="", max_length=255)
    record_id: str = Field(default="", max_length=128)
    host: str = Field(default="", max_length=255)
    details: Dict[str, Any] = Field(default_factory=dict)


class EventBatch(BaseModel):
    events: List[EventIn]
    queue_length: int = 0


class EventBatchResponse(BaseModel):
    accepted: int
    duplicates: int


class HeartbeatRequest(BaseModel):
    ip_address: str = Field(default="", max_length=64)
    mac_address: str = Field(default="", max_length=32)
    os_name: str = Field(default="", max_length=255)
    agent_version: str = Field(default="", max_length=32)
    is_admin: bool = False
    queue_length: int = 0
    device_info: Optional[Dict[str, Any]] = None      # full info, sent now and then


class HeartbeatResponse(BaseModel):
    status: str
    server_time: datetime
    upload_interval: int
    new_api_key: Optional[str] = None      # set after the owner rotated the key


# ------------------------------------------------------------------ read API
class AgentOut(BaseModel):
    id: str
    name: str
    status: str                 # pending | active
    key_pointer: str            # e.g. AK4831-01 - identifies the key, not secret
    hostname: str
    platform: str
    os_name: str
    ip_address: str
    mac_address: str
    public_ip: str
    agent_version: str
    is_admin: bool
    online: bool
    revoked: bool
    created_at: datetime
    last_seen: Optional[datetime]
    last_upload: Optional[datetime]
    events_received: int
    queue_length: int


class EventOut(BaseModel):
    id: int
    agent_id: str
    hostname: str
    timestamp: datetime
    level: str
    category: str
    source: str
    code: str
    description: str
    log_name: str
    record_id: str
    details: Dict[str, Any]
    received_at: datetime


class EventPage(BaseModel):
    total: int
    items: List[EventOut]
