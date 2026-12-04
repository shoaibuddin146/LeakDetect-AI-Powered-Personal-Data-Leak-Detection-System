"""
Pwned Passwords - FREE, no API key. Uses k-anonymity: only the first 5 chars of
the SHA-1 hash are sent, so the real password never leaves this server.
Docs: https://haveibeenpwned.com/API/v3#PwnedPasswords
"""
import requests

from console import log

from utils import is_sha1_hex, sha1_upper
from .base import BaseSource, Finding, SourceError, USER_AGENT

URL = 'https://api.pwnedpasswords.com/range/{}'


class PwnedPasswordsSource(BaseSource):
    name = 'PwnedPasswords'

    def __init__(self, http=None):
        self.http = http or requests

    def scan(self, items):
        findings = []
        for item in items:
            if item.data_type != 'password':
                continue
            h = item.data_value.upper() if is_sha1_hex(item.data_value) else sha1_upper(item.data_value)
            prefix, suffix = h[:5], h[5:]
            log('SOURCE', f'PwnedPasswords: GET /range/{prefix} (only 5 hash chars leave this PC - k-anonymity)')
            try:
                r = self.http.get(URL.format(prefix), timeout=15,
                                  headers={'Add-Padding': 'true', 'User-Agent': USER_AGENT})
                r.raise_for_status()
            except requests.RequestException as e:
                raise SourceError(f'network error: {e}')
            log('SOURCE', f'  HTTP {r.status_code} -> {len(r.text.splitlines())} candidate hashes, comparing locally')
            hit = False
            for line in r.text.splitlines():
                line_hash, _, count = line.strip().partition(':')
                if line_hash == suffix and count.isdigit() and int(count) > 0:
                    findings.append(Finding(
                        monitored_id=item.id, data_type='password',
                        matched_value='\u2022' * 8,
                        source_name=self.name,
                        source_url='https://haveibeenpwned.com/Passwords',
                        snippet=f'This password appears {int(count):,} times in known '
                                f'breach collections. Anyone can guess it - stop using it.',
                        confidence=1.0))
                    hit = True
                    log('SOURCE', f'  MATCH: password seen {int(count):,} times in breaches', 'warn')
                    break
            if not hit:
                log('SOURCE', '  no match -> password not found in known breaches', 'ok')
        return findings
