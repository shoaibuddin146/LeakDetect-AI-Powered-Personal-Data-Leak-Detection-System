from dataclasses import dataclass

USER_AGENT = 'DataLeakDetector/2.0 (personal data exposure monitor; educational)'


class SourceError(Exception):
    """A source failed (network error, bad response, bad credentials)."""


class RateLimited(SourceError):
    """The remote API told us to slow down (HTTP 429/403 rate limit)."""


@dataclass
class Finding:
    monitored_id: int
    data_type: str
    matched_value: str      # already masked where sensitive
    source_name: str
    source_url: str         # also used for de-duplication
    snippet: str
    confidence: float = 1.0


class BaseSource:
    name = 'base'

    def enabled(self) -> bool:
        return True

    def scan(self, items):
        """items: objects with .id .data_type .data_value. Returns [Finding]."""
        raise NotImplementedError
