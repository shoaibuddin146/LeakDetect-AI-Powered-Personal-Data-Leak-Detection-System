"""
Type-aware matching. Fuzzy matching is ONLY safe for text like emails.
For numbers (card, SSN, phone) and secrets, a near-match is a different value,
so those use exact comparison.
"""
from detectors.fuzzy_matcher import find_best_match
from utils import digits_only, sha1_upper, is_sha1_hex


def match_item(item, candidates, threshold=0.85):
    """Return (matched_candidate, score) or None."""
    t, stored = item.data_type, item.data_value
    if t == 'email':
        cand, score = find_best_match(stored, candidates)
        return (cand, score) if cand and score >= threshold else None
    if t == 'password':
        target = stored.upper() if is_sha1_hex(stored) else sha1_upper(stored)
        for c in candidates:
            if sha1_upper(c) == target:
                return c, 1.0
        return None
    if t in ('phone', 'ssn', 'credit_card'):
        for c in candidates:
            if digits_only(c) and digits_only(c) == digits_only(stored):
                return c, 1.0
        return None
    if t == 'api_key':
        return (stored, 1.0) if stored in candidates else None
    return None
