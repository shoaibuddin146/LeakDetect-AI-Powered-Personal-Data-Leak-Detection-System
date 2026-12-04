"""Small pure helpers shared by models, sources and the matcher."""
import hashlib
import re


def sha1_upper(value: str) -> str:
    return hashlib.sha1(value.encode('utf-8')).hexdigest().upper()


def is_sha1_hex(value: str) -> bool:
    return bool(re.fullmatch(r'[0-9a-fA-F]{40}', value or ''))


def digits_only(value: str) -> str:
    return re.sub(r'\D', '', value or '')


def mask_value(data_type: str, value: str) -> str:
    """Never show full sensitive values in the UI, alerts or the database."""
    value = value or ''
    if data_type == 'password':
        return '\u2022' * 8
    if data_type in ('ssn', 'sin', 'credit_card', 'phone'):
        d = digits_only(value)
        return '\u2022' * max(len(d) - 4, 0) + d[-4:]
    if data_type == 'api_key':
        return value[:6] + '\u2026' if len(value) > 6 else '\u2022' * len(value)
    return value
