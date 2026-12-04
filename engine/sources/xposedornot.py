"""
XposedOrNot - FREE email breach lookup, no API key.
Docs: https://xposedornot.com  (free tier is rate limited, roughly 1-2 req/sec
and a limited number per hour/day, so we pace requests and stop on HTTP 429).
"""
import time
from urllib.parse import quote

import requests

from console import log

from .base import BaseSource, Finding, RateLimited, SourceError, USER_AGENT

URL = 'https://api.xposedornot.com/v1/check-email/{}'


def _flatten(breaches):
    out = []
    for b in breaches or []:
        if isinstance(b, (list, tuple)):
            out.extend(str(x) for x in b)
        elif b:
            out.append(str(b))
    return out


class XposedOrNotSource(BaseSource):
    name = 'XposedOrNot'

    def __init__(self, delay=1.2, http=None):
        self.delay = delay
        self.http = http or requests

    def scan(self, items):
        findings = []
        emails = [i for i in items if i.data_type == 'email']
        log('SOURCE', f'XposedOrNot: {len(emails)} email(s) to check (free API, paced {self.delay}s apart)')
        for n, item in enumerate(emails):
            if n:
                time.sleep(self.delay)
            log('SOURCE', f'XposedOrNot: GET /v1/check-email/[REDACTED]')
            try:
                r = self.http.get(URL.format(quote(item.data_value, safe='')),
                                  headers={'User-Agent': USER_AGENT}, timeout=15)
            except requests.RequestException as e:
                raise SourceError(f'network error: {e}')
            if r.status_code == 404:        # not found in any breach = good news
                log('SOURCE', '  HTTP 404 -> not found in any breach (good news)', 'ok')
                continue
            if r.status_code == 429:
                raise RateLimited('XposedOrNot rate limit reached')
            if r.status_code != 200:
                raise SourceError(f'unexpected HTTP {r.status_code}')
            names = _flatten(r.json().get('breaches'))
            log('SOURCE', f'  HTTP 200 -> found in {len(names)} breach(es): {", ".join(names[:6])}', 'warn')
            for breach in names:
                findings.append(Finding(
                    monitored_id=item.id, data_type='email',
                    matched_value=item.data_value,
                    source_name=self.name,
                    source_url=f'https://xposedornot.com/#breach-{quote(breach)}',
                    snippet=f"Email address appears in the '{breach}' data breach "
                            f"(reported by XposedOrNot).",
                    confidence=1.0))
        return findings
