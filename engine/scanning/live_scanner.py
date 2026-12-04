"""
Real-time scan engine: sources -> findings -> de-dupe -> AI triage -> store -> alert.
Used by both the manual "Scan Now" button and the background scheduler.
Every step is printed to the console (see console.py).
"""
import threading
import re
import time
from collections import Counter
from datetime import datetime

from ai_analyzer import local_assess
from privacy_cloud import cloud_assess
from scan_options import ScanOptions
from local_pipeline import analyze_finding
from local_ml import assess as assess_ml
from alert_system import send_alert
from console import log
from models import db, User, MonitoredData, Detection, ScrapedContent, SourceLog, Alert
from sources import build_sources, RateLimited

_lock = threading.Lock()


def _save_content(item):
    db.session.add(ScrapedContent(source_name=item['source_name'], source_url=item['source_url'],
                                  content=item['content'], scraped_at=item['scraped_at']))


def _log_source(source, status, message=''):
    db.session.add(SourceLog(source=source, status=status, message=message[:500]))
    db.session.commit()


def _finding_label(f):
    """Describe a finding without printing the monitored value or raw content."""
    if f.source_name == 'XposedOrNot':
        match = re.search(r"appears in the '([^']{1,100})' data breach", f.snippet or '')
        if match:
            # Remove terminal control characters from external breach labels.
            breach = re.sub(r'[\x00-\x1f\x7f]', '', match.group(1))
            return f"Breach: {breach}"
    return f"Type: {f.data_type}"


def _store(app, user, item, f, options):
    """Persist one finding if it is new. Returns True when a new Detection was created."""
    exists = next((d for d in Detection.query.filter_by(
        user_id=user.id, monitored_data_id=item.id, source_url=f.source_url).all()
        if d.matched_value == f.matched_value), None)
    if exists:
        log('STORE', f'Existing detection #{exists.id} from {f.source_name}. {_finding_label(f)}. No duplicate saved.')
        return False

    log('DETECTION', f'Finding received from {f.source_name}. {_finding_label(f)}. Starting analysis.', 'warn')
    secret = '' if item.data_type == 'password' else item.data_value
    local_evidence = (analyze_finding(f, secret, app.config.get('FUZZY_MATCH_THRESHOLD', 0.85))
                      if options.local_analysis else {'types': [], 'matched_locally': False, 'risk_hint': 'MEDIUM', 'ner_enabled': False})
    if options.ml_classifier or options.isolation_forest:
        try:
            ml = assess_ml(f.snippet or '', options.ml_classifier, options.isolation_forest)
            log('ML', f"synthetic-trained indicators: {ml}; not evidence of a breach")
        except Exception as exc:
            log('ML', f"{type(exc).__name__}: ML unavailable; continuing with rules", 'warn')
    log('LOCAL', f"analysis={'ON' if options.local_analysis else 'OFF'}; "
                 f"categories={','.join(local_evidence['types']) or 'none'}; "
                 f"local_match={local_evidence['matched_locally']}")
    # Rule-based risk assessment remains available even when AI is switched off.
    ai = local_assess(f.data_type, f.confidence, f.source_name, '')
    if not options.local_analysis:
        ai['provider'] = 'rules'
        log('LOCAL', 'AI disabled for this scan; using pattern matching and rule-based risk assessment.')
    # Cloud triage is limited to nonsensitive identifiers and never receives
    # payment cards, identity numbers, password hashes, or API keys.
    if options.cloud_triage and item.data_type in ('email', 'domain', 'phone'):
        if not app.config.get('ANTHROPIC_API_KEY'):
            log('CLOUD', 'Claude API key is not configured. Continuing with local risk assessment.', 'warn')
        else:
            try:
                ai = cloud_assess(f, local_evidence, app.config)
            except Exception as exc:
                log('CLOUD', f'{type(exc).__name__} - using local assessment', 'warn')
    else:
        log('CLOUD', 'Cloud risk analysis skipped for this finding.')

    d = Detection(user_id=user.id, monitored_data_id=item.id, data_type=f.data_type,
                  matched_value=f.matched_value, source_url=f.source_url, snippet=f.snippet,
                  match_confidence=f.confidence, source_name=f.source_name,
                  risk_level=ai['risk'] if ai['is_real_leak'] else 'LOW',
                  ai_summary=ai['summary'], ai_action=ai['action'], ai_provider=ai['provider'],
                  detected_at=datetime.utcnow())
    db.session.add(d)
    db.session.flush()
    log('DETECTION', f'Saved detection #{d.id}. Source: {f.source_name}. {_finding_label(f)}. Risk: {d.risk_level}.', 'warn')

    if ai['is_real_leak'] and options.alerts:
        for channel, status in send_alert(app, user, d).items():
            db.session.add(Alert(user_id=user.id, detection_id=d.id, channel=channel, status=status))
            log('ALERT', f'{channel} alert -> {status}')
    else:
        log('STORE', 'Finding assessed as low risk; no alert sent.')
    db.session.commit()
    return True


def run_scan(app, user_id=None, trigger='scheduler', options=None):
    """Scan one user (user_id) or everyone. Safe to call from any thread."""
    if not _lock.acquire(blocking=False):
        log('SCAN', 'A scan is already running. This request was skipped.', 'warn')
        return {'busy': True, 'new_detections': 0, 'sources': {}}
    options = options or ScanOptions.scheduled(app.config)
    summary = {'busy': False, 'new_detections': 0, 'sources': {}}
    t_start = time.time()
    try:
        with app.app_context():
            log('SCAN', f'Scan started. Trigger: {trigger}', 'ok')
            users = [User.query.get(user_id)] if user_id else User.query.all()
            cfg = dict(app.config)
            cfg['AI_WEB_SEARCH'] = options.cloud_web_search
            cfg['PHONE_WEB_SEARCH'] = bool(cfg.get('PHONE_WEB_SEARCH', False) and options.cloud_web_search)
            cfg['SCRAPER_MODE'] = ('both' if options.mock else 'live') if cfg.get('SCRAPER_MODE') != 'mock' else ('mock' if options.mock else 'live')
            sources = build_sources(cfg, on_content=_save_content)
            switches = {'XposedOrNot': options.xposed, 'PwnedPasswords': options.passwords,
                        'HIBP-BreachFeed': options.hibp_feed, 'GitHubCodeSearch': options.github,
                        'ClaudeWebSearch': options.cloud_web_search, 'MockPasteSite': options.mock}
            sources = [src for src in sources if switches.get(src.name, options.mock if 'Mock' in src.name else True)]
            log('OPTIONS', ', '.join(f'{k}={v}' for k,v in vars(options).items()))
            log('SCAN', 'active sources: ' + (', '.join(s.name for s in sources) or 'NONE'))
            for user in filter(None, users):
                items = MonitoredData.query.filter_by(user_id=user.id).all()
                if not items:
                    log('SCAN', f'{user.email}: nothing to monitor yet (add items on the Monitor page)', 'warn')
                    continue
                kinds = ', '.join(f'{n} {t}' for t, n in Counter(i.data_type for i in items).items())
                log('SCAN', f'checking {user.email}: {len(items)} item(s) [{kinds}]')
                # Route each monitored type only to sources that support it.
                # A phone number does not need password or email breach queries.
                # Payment/identity numbers remain masked and local-only.
                by_type = {}
                for item in items:
                    by_type.setdefault(item.data_type, []).append(item)
                for dtype, group in by_type.items():
                    log('SCAN', f'{dtype}: {len(group)} monitored item(s)')
                    if dtype in ('credit_card', 'ssn', 'sin'):
                        log('LOCAL', f'{dtype}: validation and synthetic exposure comparison were completed when added. '
                            'Only a masked reference is stored; a live exposure lookup is not available.')
                    elif dtype == 'phone':
                        log('LOCAL', 'phone: number format checked when added. '
                            'Local AI cannot independently verify phone exposure.')
                        if not cfg.get('PHONE_WEB_SEARCH'):
                            log('PHONE', 'Public phone search not run. Enable Cloud AI and PHONE_WEB_SEARCH=true '
                                'to allow sending the number to Anthropic.')
                    elif dtype == 'password':
                        log('SCAN', 'password: using the Pwned Passwords partial-hash service only.')
                source_types = {
                    'XposedOrNot': {'email'},
                    'PwnedPasswords': {'password'},
                    'HIBP-BreachFeed': {'domain'},
                    'GitHubCodeSearch': {'email'},
                    'ClaudeWebSearch': {'email', 'domain'} | ({'phone'} if cfg.get('PHONE_WEB_SEARCH') else set()),
                    'MockPasteSite': {'email', 'phone', 'domain'},
                }
                for src in sources:
                    accepted = source_types.get(src.name, {'email', 'domain'})
                    targets = [i for i in items if i.data_type in accepted]
                    if not targets:
                        log('SOURCE', f'{src.name}: skipped; no supported monitored items.')
                        continue
                    log('SOURCE', f'{src.name}: checking {len(targets)} supported item(s).')
                    t0 = time.time()
                    try:
                        findings = src.scan(targets)
                        summary['sources'][src.name] = 'ok'
                        _log_source(src.name, 'ok', f'{len(findings)} finding(s)')
                        log('SOURCE', f'{src.name} finished in {time.time() - t0:.1f}s: {len(findings)} finding(s)', 'ok')
                        for finding in findings:
                            log('DETECTION', f'Found by {src.name}. {_finding_label(finding)}.', 'warn')
                    except RateLimited as e:
                        summary['sources'][src.name] = 'rate_limited'
                        _log_source(src.name, 'rate_limited', str(e))
                        log('SOURCE', f'{src.name} rate limited. Try again later.', 'warn')
                        continue
                    except Exception as e:
                        summary['sources'][src.name] = 'error'
                        _log_source(src.name, 'error', type(e).__name__)
                        log('SOURCE', f'{src.name} failed ({type(e).__name__}). Sensitive details hidden.', 'error')
                        continue
                    by_id = {i.id: i for i in targets}
                    for finding in findings:
                        item = by_id.get(finding.monitored_id)
                        if item and _store(app, user, item, finding, options):
                            summary['new_detections'] += 1
            db.session.commit()
            states = Counter(summary['sources'].values())
            log('SCAN', f"===== SCAN END in {time.time() - t_start:.1f}s: {summary['new_detections']} new detection(s); "
                        f"sources ok={states['ok']} rate_limited={states['rate_limited']} error={states['error']} =====", 'ok')
    finally:
        _lock.release()
    return summary
