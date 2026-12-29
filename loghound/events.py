"""Normalized event model shared by the parsers and the correlator.

Every log line loghound understands becomes one :class:`Event`.  Lines it
does not understand are counted as unparsed, never guessed at.

Event kinds
-----------
``auth_failure``    sshd password/publickey authentication failure
``invalid_user``    sshd "Invalid user" pre-authentication rejection
``auth_success``    sshd accepted password/publickey login
``sudo``            sudo command execution (local event, no source IP)
``sudo_failure``    sudo incorrect-password attempts (local event)
``user_created``    useradd/adduser account creation (local event)
``authorized_keys`` a log line referencing an ``authorized_keys`` file
``web_request``     one Apache/Nginx access-log request
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, Optional


@dataclass
class Event:
    """One normalized log event.

    ``timestamp`` is a naive datetime.  Web-log timestamps carry a UTC
    offset and are converted to UTC; auth-log timestamps are taken as
    logged (classic syslog has no year or offset - see the README's
    Methodology section for the assumptions this implies).
    """

    timestamp: datetime
    kind: str
    ip: Optional[str] = None
    user: Optional[str] = None
    detail: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self):
        data = {
            "timestamp": self.timestamp.isoformat(),
            "kind": self.kind,
            "ip": self.ip,
            "user": self.user,
        }
        data.update(self.detail)
        return data
