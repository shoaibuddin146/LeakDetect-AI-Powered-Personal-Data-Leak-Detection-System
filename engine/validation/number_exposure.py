"""Local exposure comparison against explicitly synthetic research fixtures.

This is not a live payment-card, SSN or SIN breach service. Full values are
compared in memory only and must not be logged or persisted.
"""
import re

# Synthetic, non-issued test identifiers used only for reproducible demonstrations.
DEMO_RECORDS = {
    'credit_card': {'4242424242424242': 'Synthetic card exposure dataset'},
    'ssn': {'123456789': 'Synthetic identity exposure dataset'},
    'sin': {'046454286': 'Synthetic identity exposure dataset'},
}


def check_demo_exposure(kind, value):
    """Return a named demo source or None. Never asserts a real-world breach."""
    digits = re.sub(r'\D', '', value)
    return DEMO_RECORDS.get(kind, {}).get(digits)
