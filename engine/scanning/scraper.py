"""
Scraping Engine
MockScraper generates safe, synthetic "leak" content locally so the whole
detection pipeline can be exercised end-to-end with zero network calls -
useful for demos, coursework, and testing.

WebScraper is a stub showing where real, ToS-respecting scraping (paste
sites, breach-database APIs, etc.) would be plugged in. It is NOT enabled
by default; see README.md for the legal/ethical notes before enabling it.
"""
import random
import uuid
from datetime import datetime


class MockScraper:
    """Generates synthetic scraped content containing fake PII for safe testing."""

    SAMPLE_TEMPLATES = [
        "Leaked database dump #{n}: contact {email}, phone {phone}. Password was {password}.",
        "Forum post: user reported their card {card} was charged without consent. Email on file: {email}.",
        "Paste #{n} - credentials list:\nemail: {email}\npassword: {password}\napi_key: {api_key}",
        "Support ticket #{n}: customer phone {phone}, ssn on file ending confirmed via {ssn}.",
        "Random public paste with no sensitive data, just some notes about paste #{n}.",
    ]

    def __init__(self):
        self.fake_emails = ['test.user@example.com', 'demo123@mailinator.test', 'sample.leak@fakemail.dev']
        self.fake_phones = ['555-123-4567', '(555) 987-6543', '555.222.1111']
        self.fake_cards = ['4532015112830366', '4916338506082832']  # Luhn-valid test numbers
        self.fake_ssns = ['123-45-6789', '987-65-4321']
        self.fake_passwords = ['Summer2024!', 'hunter2', 'P@ssw0rd123']
        self.fake_api_keys = ['sk-test1234567890abcdef1234', 'api_key_9f8e7d6c5b4a3210']

    def _generate_item(self, n):
        template = random.choice(self.SAMPLE_TEMPLATES)
        content = template.format(
            n=n,
            email=random.choice(self.fake_emails),
            phone=random.choice(self.fake_phones),
            card=random.choice(self.fake_cards),
            ssn=random.choice(self.fake_ssns),
            password=random.choice(self.fake_passwords),
            api_key=random.choice(self.fake_api_keys),
        )
        return {
            'source_name': 'MockPasteSite',
            'source_url': f'https://mock-paste-site.local/paste/{uuid.uuid4().hex[:8]}',
            'content': content,
            'scraped_at': datetime.utcnow(),
        }

    def scrape(self, count=10):
        """Return a list of synthetic scraped content items."""
        return [self._generate_item(i) for i in range(1, count + 1)]


class WebScraper:
    """
    Stub for a real scraper. Not implemented / not enabled by default.
    If you extend this for a real deployment:
      - Respect robots.txt and each site's Terms of Service
      - Prefer official APIs (e.g. Have I Been Pwned API) over scraping
      - Rate-limit requests and identify your bot honestly
      - Never scrape or store real PII you are not authorized to handle
    """

    def __init__(self, sources=None):
        self.sources = sources or []

    def scrape(self, count=10):
        raise NotImplementedError(
            "Live scraping is not implemented in this starter project. "
            "Use MockScraper for testing, or implement source-specific "
            "scrapers here in line with each source's Terms of Service."
        )


def get_scraper(mode='mock'):
    if mode == 'live':
        return WebScraper()
    return MockScraper()
