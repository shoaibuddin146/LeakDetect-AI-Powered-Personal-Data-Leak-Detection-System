"""
PII Pattern Detection Engine
Detects common categories of personally identifiable information in text
using regular expressions, with additional validation (e.g. Luhn check
for credit card numbers) to reduce false positives.
"""
import re

EMAIL_PATTERN = re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b')
PHONE_PATTERN = re.compile(r'(\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b')
SSN_PATTERN = re.compile(r'\b\d{3}-\d{2}-\d{4}\b')
CREDIT_CARD_PATTERN = re.compile(r'\b(?:\d[ -]*?){13,16}\b')
API_KEY_PATTERN = re.compile(r'\b(?:sk|pk|api|key|token)[-_][A-Za-z0-9]{16,}\b', re.IGNORECASE)
# Loose "password leak" pattern: word "password" / "pwd" / "pass" followed by a value
PASSWORD_PATTERN = re.compile(
    r'\b(?:password|pwd|pass)\s*[:=]\s*(\S+)', re.IGNORECASE
)


def luhn_check(card_number: str) -> bool:
    """Validate a credit card number using the Luhn algorithm."""
    digits = [int(d) for d in re.sub(r'\D', '', card_number)]
    if len(digits) < 13 or len(digits) > 19:
        return False

    total = 0
    reverse_digits = digits[::-1]
    for i, d in enumerate(reverse_digits):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def detect_emails(text: str):
    return list(set(EMAIL_PATTERN.findall(text)))


def detect_phones(text: str):
    results = [m.group(0) for m in PHONE_PATTERN.finditer(text)]
    # Filter out obviously-too-short junk
    return list(set(r for r in results if len(re.sub(r'\D', '', r)) >= 10))


def detect_ssns(text: str):
    return list(set(SSN_PATTERN.findall(text)))


def detect_credit_cards(text: str):
    candidates = CREDIT_CARD_PATTERN.findall(text)
    valid = [c for c in candidates if luhn_check(c)]
    return list(set(valid))


def detect_api_keys(text: str):
    return list(set(API_KEY_PATTERN.findall(text)))


def detect_passwords(text: str):
    return list(set(PASSWORD_PATTERN.findall(text)))


DETECTORS = {
    'email': detect_emails,
    'phone': detect_phones,
    'ssn': detect_ssns,
    'credit_card': detect_credit_cards,
    'api_key': detect_api_keys,
    'password': detect_passwords,
}


def scan_text(text: str, data_types=None):
    """
    Run all (or a subset of) PII detectors against a block of text.
    Returns a dict of {data_type: [matches]}.
    """
    data_types = data_types or DETECTORS.keys()
    results = {}
    for dtype in data_types:
        detector_fn = DETECTORS.get(dtype)
        if not detector_fn:
            continue
        matches = detector_fn(text)
        if matches:
            results[dtype] = matches
    return results


def risk_level_for(data_type: str, confidence: float = 1.0) -> str:
    """Assign a coarse risk level based on the type of data and match confidence."""
    critical_types = {'ssn', 'credit_card', 'password'}
    high_types = {'api_key'}
    medium_types = {'phone'}

    if data_type in critical_types and confidence >= 0.9:
        return 'CRITICAL'
    if data_type in critical_types or data_type in high_types:
        return 'HIGH'
    if data_type in medium_types:
        return 'MEDIUM'
    return 'LOW' if confidence < 0.8 else 'MEDIUM'
