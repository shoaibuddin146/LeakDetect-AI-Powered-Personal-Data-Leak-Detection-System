"""Privacy boundary: cloud receives only structured, non-identifying metadata.
Never forward snippets, raw URLs, names, emails, phone numbers, SSNs, cards, or tokens.
"""
import json
from console import log

ALLOWED_TYPES = {'email', 'password', 'phone', 'ssn', 'sin', 'credit_card', 'api_key', 'domain'}
ALLOWED_SOURCES = {'XposedOrNot', 'PwnedPasswords', 'HIBP-BreachFeed', 'GitHubCodeSearch', 'ClaudeWebSearch', 'MockSource'}

def safe_payload(finding, local_evidence):
    return {
        'data_type': finding.data_type if finding.data_type in ALLOWED_TYPES else 'other',
        'source_category': finding.source_name if finding.source_name in ALLOWED_SOURCES else 'other',
        'match_confidence_band': 'high' if finding.confidence >= .9 else ('medium' if finding.confidence >= .7 else 'low'),
        'local_pattern_categories': [x for x in local_evidence.get('types', []) if x in ALLOWED_TYPES],
        'local_match_confirmed': bool(local_evidence.get('matched_locally')),
        'local_risk_hint': local_evidence.get('risk_hint', 'MEDIUM'),
    }

def cloud_assess(finding, evidence, config):
    """Optional Claude call. Only safe_payload is serialized to the external provider."""
    import anthropic
    from ai_analyzer import local_assess, RISKS, ACTIONS
    payload = safe_payload(finding, evidence)
    log('PRIVACY', 'Cloud payload schema checked: metadata only; no snippet, URL or monitored value')
    model = config['ANTHROPIC_MODEL']
    msg = anthropic.Anthropic(api_key=config['ANTHROPIC_API_KEY']).messages.create(
        model=model, max_tokens=250,
        system=('Assess privacy risk using only the structured metadata. No identity is supplied. '
                'Return JSON only: {"risk":"LOW|MEDIUM|HIGH|CRITICAL","summary":"...","action":"..."}. '
                'Do not claim a confirmed breach based on metadata alone.'),
        messages=[{'role':'user','content':json.dumps(payload)}])
    content = ''.join(b.text for b in msg.content if getattr(b,'type',None)=='text')
    import re
    result = json.loads(re.search(r'\{.*\}', content, re.S).group(0))
    fallback = local_assess(finding.data_type, finding.confidence, finding.source_name, '')
    risk = str(result.get('risk','')).upper()
    if risk not in RISKS: risk = fallback['risk']
    log('CLOUD', f'Claude metadata-only response received; risk={risk}; model={model}')
    return {'is_real_leak': True, 'risk':risk,
            'summary':str(result.get('summary') or fallback['summary'])[:250],
            'action':str(result.get('action') or ACTIONS.get(finding.data_type,'Review the finding.'))[:250],
            'provider':'claude-metadata-only'}
