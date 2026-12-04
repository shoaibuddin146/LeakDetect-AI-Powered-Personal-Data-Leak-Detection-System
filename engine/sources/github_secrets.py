"""
GitHub code search - FREE with a personal access token (no scopes needed).
Finds your monitored EMAIL committed in public code. The search endpoint allows
about 10 requests/minute, so we pace requests and cap queries per scan.
We deliberately do NOT search GitHub for passwords/API keys: that would send the
secret itself to a third party.
"""
import time

import requests

from console import log

from .base import BaseSource, Finding, RateLimited, SourceError, USER_AGENT

URL = 'https://api.github.com/search/code'


class GitHubSource(BaseSource):
    name = 'GitHubCodeSearch'

    def __init__(self, token='', max_queries=5, delay=7.0, http=None):
        self.token = token
        self.max_queries = max_queries
        self.delay = delay
        self.http = http or requests

    def enabled(self):
        return bool(self.token)

    def scan(self, items):
        findings = []
        emails = [i for i in items if i.data_type == 'email'][:self.max_queries]
        log('SOURCE', f'GitHubCodeSearch: searching public code for {len(emails)} email(s)')
        for n, item in enumerate(emails):
            if n:
                time.sleep(self.delay)
            try:
                r = self.http.get(URL, params={'q': f'"{item.data_value}"', 'per_page': 5}, timeout=20,
                                  headers={'Authorization': f'Bearer {self.token}',
                                           'Accept': 'application/vnd.github.text-match+json',
                                           'X-GitHub-Api-Version': '2022-11-28',
                                           'User-Agent': USER_AGENT})
            except requests.RequestException as e:
                raise SourceError(f'network error: {e}')
            if r.status_code in (403, 429):
                raise RateLimited('GitHub search rate limit reached')
            if r.status_code == 401:
                raise SourceError('GitHub token rejected (HTTP 401)')
            if r.status_code != 200:
                raise SourceError(f'unexpected HTTP {r.status_code}')
            hits = r.json().get('items', [])
            log('SOURCE', f'  HTTP 200 -> {len(hits)} public file(s) mention [REDACTED]', 'warn' if hits else 'info')
            for hit in hits:
                frag = ''
                for tm in hit.get('text_matches', []):
                    frag = tm.get('fragment', '')
                    break
                findings.append(Finding(
                    monitored_id=item.id, data_type='email',
                    matched_value=item.data_value, source_name=self.name,
                    source_url=hit.get('html_url', ''),
                    snippet=f"File {hit.get('path')} in {hit.get('repository', {}).get('full_name')}:\n{frag[:400]}",
                    confidence=0.7))   # an email in code is often benign - AI triages
        return findings
