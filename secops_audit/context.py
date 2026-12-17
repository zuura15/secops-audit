"""Per-run context passed to every check module."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from secops_audit.netprobe import NetProbe
from secops_audit.state import StateStore
from secops_audit.util import utcnow


class Context:
    def __init__(
        self,
        host: Any,
        config: dict[str, Any],
        *,
        state: Optional[StateStore] = None,
        profile: str = "standard",
        threat_feed: Optional[dict[str, Any]] = None,
        threat_error: Optional[str] = None,
        now: Optional[datetime] = None,
        verbose: bool = False,
        netprobe: Optional[NetProbe] = None,
        github: Any = None,
    ) -> None:
        self.host = host
        self.config = config
        self.state = state
        self.profile = profile
        self.threat_feed = threat_feed
        self.threat_error = threat_error
        self.now = now or utcnow()
        self.verbose = verbose
        self.netprobe = netprobe or NetProbe()
        self.github = github
        self.cache: dict[str, Any] = {}
