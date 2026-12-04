"""Offline demo source: synthetic leaks only, zero network calls."""
from detectors.pii_detector import scan_text
from matching import match_item
from scraper import MockScraper
from utils import mask_value
from console import log
from .base import BaseSource, Finding


class MockSource(BaseSource):
    name = 'MockPasteSite'

    def __init__(self, threshold=0.85, count=15, on_content=None):
        self.threshold, self.count, self.on_content = threshold, count, on_content
        self.scraper = MockScraper()

    def scan(self, items):
        by_type = {}
        for i in items:
            by_type.setdefault(i.data_type, []).append(i)
        findings = []
        log('SOURCE', f'MockPasteSite: generating {self.count} synthetic pastes (offline demo)')
        for s in self.scraper.scrape(count=self.count):
            if self.on_content:
                self.on_content(s)
            for dtype, cands in scan_text(s['content']).items():
                for item in by_type.get(dtype, []):
                    hit = match_item(item, cands, self.threshold)
                    if hit:
                        cand, score = hit
                        findings.append(Finding(
                            monitored_id=item.id, data_type=dtype,
                            matched_value=mask_value(dtype, cand),
                            source_name=self.name, source_url=s['source_url'],
                            snippet=s['content'][:500], confidence=score))
        return findings
