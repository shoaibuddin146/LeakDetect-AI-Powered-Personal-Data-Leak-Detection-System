"""
Fuzzy Matching Engine
Catches near-matches between a user's monitored data (e.g. their real email)
and values found in scraped content (e.g. a typo'd version of that email),
using normalized Levenshtein-based similarity via rapidfuzz.
"""
from rapidfuzz import fuzz


def similarity(a: str, b: str) -> float:
    """Return a 0.0-1.0 similarity score between two strings."""
    if not a or not b:
        return 0.0
    return fuzz.ratio(a.lower().strip(), b.lower().strip()) / 100.0


def find_best_match(target: str, candidates):
    """
    Given a target string and a list of candidate strings found in scraped
    content, return the (best_candidate, score) pair with the highest
    similarity score, or (None, 0.0) if candidates is empty.
    """
    best_candidate = None
    best_score = 0.0
    for candidate in candidates:
        score = similarity(target, candidate)
        if score > best_score:
            best_score = score
            best_candidate = candidate
    return best_candidate, best_score


def is_match(target: str, candidate: str, threshold: float = 0.85) -> bool:
    return similarity(target, candidate) >= threshold


def match_against_monitored(candidates, monitored_values, threshold: float = 0.85):
    """
    Compare a list of candidate strings (found in scraped content) against a
    list of monitored values (registered by a user). Returns a list of
    (monitored_value, matched_candidate, score) tuples for every match at or
    above the threshold.
    """
    results = []
    for monitored in monitored_values:
        candidate, score = find_best_match(monitored, candidates)
        if candidate is not None and score >= threshold:
            results.append((monitored, candidate, score))
    return results
