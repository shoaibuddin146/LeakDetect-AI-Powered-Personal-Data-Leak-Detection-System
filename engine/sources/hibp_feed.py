"""
HIBP public breach list - FREE, no API key (the /breaches endpoint is public).
Used for DOMAIN monitoring: alerts when a newly published breach belongs to a
domain you watch (e.g. your company or a service you rely on).
"""
import time
from datetime import datetime, timedelta

import requests

from console import log

from .base import BaseSource, Finding, SourceError, USER_AGENT

URL = 'https://haveibeenpwned.com/api/v3/breaches'
_cache = {'at': 0.0, 'data': []}


class HibpFeedSource(BaseSource):
    name = 'HIBP-BreachFeed'

    def __init__(self, lookback_days=90, cache_seconds=3600, http=None):
        self.lookback_days = lookback_days
        self.cache_seconds = cache_seconds
        self.http = http or requests

    def _breaches(self):
        if time.time() - _cache['at'] < self.cache_seconds and _cache['data']:
            return _cache['data']
        log('SOURCE', 'HIBP-BreachFeed: downloading public breach list (cached 1h)')
        try:
            r = self.http.get(URL, headers={'User-Agent': USER_AGENT}, timeout=30)
            r.raise_for_status()
        except requests.RequestException as e:
            raise SourceError(f'network error: {e}')
        _cache.update(at=time.time(), data=r.json())
        return _cache['data']

    def scan(self, items):
        domains = {i.data_value.lower(): i for i in items if i.data_type == 'domain'}
        if not domains:
            return []
        log('SOURCE', f'HIBP-BreachFeed: checking {len(domains)} domain(s) against the public breach list')
        cutoff = datetime.utcnow() - timedelta(days=self.lookback_days)
        findings = []
        for b in self._breaches():
            item = domains.get((b.get('Domain') or '').lower())
            if not item:
                continue
            try:
                added = datetime.strptime(b['AddedDate'][:19], '%Y-%m-%dT%H:%M:%S')
            except (KeyError, ValueError):
                added = datetime.utcnow()
            if added < cutoff:
                continue
            log('SOURCE', f"  breach {b.get('Name')} matches domain [REDACTED]", 'warn')
            findings.append(Finding(
                monitored_id=item.id, data_type='domain',
                matched_value=item.data_value, source_name=self.name,
                source_url=f"https://haveibeenpwned.com/PwnedWebsites#{b.get('Name', '')}",
                snippet=f"{b.get('Title')} breach ({b.get('BreachDate')}), "
                        f"{b.get('PwnCount', 0):,} accounts. Data exposed: "
                        f"{', '.join(b.get('DataClasses', []))}.",
                confidence=1.0))
        return findings
