"""Per-scan feature controls; no options are persisted between requests."""
from dataclasses import dataclass

@dataclass(frozen=True)
class ScanOptions:
    xposed: bool = True
    passwords: bool = True
    hibp_feed: bool = True
    github: bool = True
    mock: bool = False
    local_analysis: bool = True
    ml_classifier: bool = False
    isolation_forest: bool = False
    cloud_triage: bool = False
    cloud_web_search: bool = False
    alerts: bool = True

    @classmethod
    def from_form(cls, form, config=None):
        """Two AI controls; data sources remain enabled independently."""
        config = config or {}
        use_local_ai = 'use_local_ai' in form
        use_cloud_ai = 'use_cloud_ai' in form
        return cls(
            xposed=True, passwords=True, hibp_feed=True, github=True,
            mock=config.get('SCRAPER_MODE') in ('mock', 'both'),
            local_analysis=use_local_ai,
            ml_classifier=use_local_ai,
            isolation_forest=use_local_ai,
            cloud_triage=use_cloud_ai and bool(config.get('ALLOW_CLOUD_AI_TRIAGE', False)),
            cloud_web_search=use_cloud_ai and bool(config.get('AI_WEB_SEARCH', False)),
            alerts=True,
        )

    @classmethod
    def scheduled(cls, config):
        return cls(cloud_triage=False, cloud_web_search=False,
                   mock=config.get('SCRAPER_MODE') == 'mock')
