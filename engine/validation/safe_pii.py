"""Local-only PII assessment. Never sends or persists input or raw matches."""
import re
from detectors.pii_detector import scan_text, luhn_check

SIN = re.compile(r'(?<!\d)(?:\d[ -]?){9}(?!\d)')

def valid_sin(value):
    digits = re.sub(r'\D', '', value)
    if len(digits) != 9 or len(set(digits)) == 1:
        return False
    total = 0
    for i, char in enumerate(digits):
        n = int(char) * (2 if i % 2 else 1)
        total += n // 10 + n % 10
    return total % 10 == 0

def valid_ssn(value):
    a, b, c = value.split('-')
    return a not in ('000', '666') and int(a) < 900 and b != '00' and c != '0000'

def mask(kind, value):
    if kind == 'email':
        name, domain = value.rsplit('@', 1)
        return name[:1] + '***@' + domain
    if kind == 'phone':
        return '***-***-' + re.sub(r'\D', '', value)[-4:]
    if kind in ('ssn', 'sin', 'credit_card'):
        return '****' + re.sub(r'\D', '', value)[-4:]
    return '[REDACTED]'

def analyze(text):
    raw = scan_text(text)
    output = {}
    for kind, matches in raw.items():
        if kind == 'ssn':
            matches = [x for x in matches if valid_ssn(x)]
        output[kind] = sorted(set(mask(kind, x) for x in matches))
    cards = re.finditer(r'(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)', text)
    output['credit_card'] = sorted(set(mask('credit_card', m.group()) for m in cards if luhn_check(m.group())))
    output['sin'] = sorted(set(mask('sin', m.group()) for m in SIN.finditer(text) if valid_sin(m.group())))
    return {k: v for k, v in output.items() if v}

COVERAGE = [
    ('Email', 'email', 'Local + known breach APIs', 'External breach coverage is incomplete'),
    ('Password', 'password', 'Local pattern + Pwned Passwords hash lookup', 'No plaintext password is needed for cloud checks'),
    ('Phone', 'phone', 'Local text analysis only', 'No dedicated live phone leak provider'),
    ('US SSN', 'ssn', 'Local text analysis only', 'Format validation does not prove an SSN was issued'),
    ('Canadian SIN', 'sin', 'Local text analysis only', 'Checksum validation does not prove a SIN was issued'),
    ('Credit card', 'credit_card', 'Local text analysis only', 'Luhn validation does not prove an active card or breach'),
    ('API key', 'api_key', 'Local generic pattern detection', 'No verified live cloud secret exposure feed'),
]
