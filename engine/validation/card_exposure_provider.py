"""Payment-card exposure provider boundary.

No public, verified card-exposure API is configured. Do not transmit complete
payment-card numbers to web search, Claude, GitHub, or arbitrary endpoints.
Only integrate an authorized provider after reviewing its API and permissions.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class ExposureStatus:
    status: str
    source: str
    detail: str


def check_real_card_exposure(_card_number: str) -> ExposureStatus:
    """Return an explicit unavailable result without transmitting card data."""
    return ExposureStatus(
        status='NOT_AVAILABLE',
        source='No authorized provider configured',
        detail='Real-world payment-card exposure was not checked.',
    )
