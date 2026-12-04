from .base import BaseSource, Finding, SourceError, RateLimited
from .xposedornot import XposedOrNotSource
from .pwned_passwords import PwnedPasswordsSource
from .hibp_feed import HibpFeedSource
from .github_secrets import GitHubSource
from .mock_source import MockSource
from .claude_search import ClaudeWebSearchSource


def build_sources(config, on_content=None):
    """SCRAPER_MODE: live (default) | mock | both."""
    mode = config.get('SCRAPER_MODE', 'live')
    sources = []
    if mode in ('live', 'both'):
        sources += [
            XposedOrNotSource(),
            PwnedPasswordsSource(),
            HibpFeedSource(lookback_days=config.get('FEED_LOOKBACK_DAYS', 90)),
            GitHubSource(token=config.get('GITHUB_TOKEN', '')),
            ClaudeWebSearchSource(api_key=config.get('ANTHROPIC_API_KEY', ''),
                                  model=config.get('ANTHROPIC_SEARCH_MODEL', 'claude-sonnet-5-5'),
                                  turned_on=config.get('AI_WEB_SEARCH', False),
                                  phone_search=config.get('PHONE_WEB_SEARCH', False)),
        ]
    if mode in ('mock', 'both'):
        sources.append(MockSource(threshold=config.get('FUZZY_MATCH_THRESHOLD', 0.85),
                                  on_content=on_content))
    return [s for s in sources if s.enabled()]
