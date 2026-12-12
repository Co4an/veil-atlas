"""EchoRPC Python SDK."""

from __future__ import annotations

import json
from dataclasses import dataclass


@dataclass
class ClientOptions:
    timeout_ms: int = 3000
    retry_count: int = 2


def parse_uri_param(key: str, value: str, opts: ClientOptions) -> bool:
    if key == "timeout":
        opts.timeout_ms = int(value)
        return True
    if key == "retry":
        opts.retry_count = int(value)
        return True
    return False


def emit_event(name: str, detail: str) -> str:
    return json.dumps({"event": name, "detail": detail})


class EchoClient:
    def connect(self, endpoint: str) -> str:
        if not endpoint:
            return emit_event("frame_drop", "missing endpoint")
        return emit_event("session_open", endpoint)
