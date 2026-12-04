"""Local-only enrichment of source findings; never performs network requests.
External sources discover candidates; this module processes the returned snippet locally.
"""
from functools import lru_cache
from local_hybrid import extract_local, match_watched
from detectors.pii_detector import risk_level_for

@lru_cache(maxsize=1)
def _spacy_available():
    try:
        import spacy
        return spacy.load('en_core_web_sm')
    except (ImportError, OSError):
        return None

def analyze_finding(finding, monitored_value='', threshold=0.85):
    """Extract PII locally and compare only the watched value's type.
    Passwords and secret values are never fuzzy-matched. This is supporting
    evidence, not proof that a breach happened.
    """
    snippet = finding.snippet or ''
    # Never send this snippet to any external AI. It remains local.
    candidates = extract_local(snippet, use_spacy=False)
    nlp = _spacy_available()
    if nlp:
        for ent in nlp(snippet[:4000]).ents:
            kind = {'PERSON': 'name', 'GPE': 'location', 'LOC': 'location', 'FAC': 'location'}.get(ent.label_)
            if kind:
                candidates.setdefault(kind, []).append(ent.text)
    watched = {finding.data_type: monitored_value} if monitored_value and finding.data_type not in ('password', 'api_key') else {}
    matches = match_watched(watched, candidates, threshold) if watched else []
    return {'types': sorted(candidates), 'matched_locally': bool(matches),
            'best_confidence': max((m['confidence'] for m in matches), default=None),
            'risk_hint': risk_level_for(finding.data_type, finding.confidence),
            'ner_enabled': nlp is not None}
