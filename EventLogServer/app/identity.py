"""Readable agent IDs and API keys.

  Agent ID   AG4831-01-011226
             |  |    |  +-- registration date DDMMYY (server's local date)
             |  |    +----- OS code: 01 = Windows, 02 = Linux
             |  +---------- 4 random digits, unique per agent
             +------------- "AG" = agent

  API key    AK4831-01_x7Kp2...(40 random letters/digits)
             +-----------+ +-------------------------+
             pointer: same    secret part (about 238 bits of randomness)
             number + OS as   - only its hash is stored on the server
             the agent ID

The pointer is not secret. It lets a person see which device a key belongs
to. The security comes from the random part behind it.
"""

from __future__ import annotations

import re
import secrets
import string
from datetime import datetime
from typing import Callable

OS_CODES = {"windows": "01", "linux": "02"}
AGENT_PREFIX = "AG"
KEY_PREFIX = "AK"
SECRET_LENGTH = 40
_ALPHABET = string.ascii_letters + string.digits

AGENT_ID_RE = re.compile(r"^AG(\d{4})-(0[12])-(\d{6})$")
API_KEY_RE = re.compile(r"^AK(\d{4})-(0[12])_([A-Za-z0-9]{%d})$" % SECRET_LENGTH)


class IdSpaceFull(Exception):
    """All 10,000 agent numbers are in use."""


def os_code(platform: str) -> str:
    code = OS_CODES.get(platform.strip().lower())
    if code is None:
        raise ValueError(f"Unsupported platform '{platform}' (expected Windows or Linux)")
    return code


def new_agent_number(is_taken: Callable[[str], bool]) -> str:
    """Pick a random unused 4-digit number (0000-9999)."""
    for _ in range(200):
        number = f"{secrets.randbelow(10000):04d}"
        if not is_taken(number):
            return number
    # nearly full: scan for any free number
    for n in range(10000):
        number = f"{n:04d}"
        if not is_taken(number):
            return number
    raise IdSpaceFull("All 10,000 agent numbers are in use")


def make_agent_id(number: str, code: str, when: datetime | None = None) -> str:
    when = when or datetime.now()
    return f"{AGENT_PREFIX}{number}-{code}-{when:%d%m%y}"


def key_pointer(number: str, code: str) -> str:
    return f"{KEY_PREFIX}{number}-{code}"


def make_api_key(number: str, code: str) -> str:
    secret = "".join(secrets.choice(_ALPHABET) for _ in range(SECRET_LENGTH))
    return f"{key_pointer(number, code)}_{secret}"


def looks_like_api_key(value: str) -> bool:
    return bool(API_KEY_RE.match(value))
