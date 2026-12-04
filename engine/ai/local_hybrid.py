"""Proposal-aligned offline hybrid prototype. Synthetic evaluation only.
Optional spaCy and scikit-learn dependencies; never calls external services.
"""
import re
from detectors.pii_detector import scan_text
from detectors.fuzzy_matcher import similarity

NAME_RE = re.compile(r'\b(?:name|customer|person)\s*:\s*([A-Z][a-z]+\s+[A-Z][a-z]+)\b')
ADDRESS_RE = re.compile(r'\b\d{1,5}\s+[A-Z][\w. -]{2,45}\s(?:Street|St|Road|Rd|Avenue|Ave|Drive|Dr)\b', re.I)

def extract_local(text, use_spacy=True):
    """Return candidates from deterministic rules and optional local spaCy NER."""
    result = {k: sorted(set(v)) for k, v in scan_text(text).items()}
    result['name'] = NAME_RE.findall(text)
    result['address'] = ADDRESS_RE.findall(text)
    if use_spacy:
        try:
            import spacy
            nlp = spacy.load('en_core_web_sm')
            for ent in nlp(text).ents:
                kind = {'PERSON': 'name', 'GPE': 'location', 'LOC': 'location', 'FAC': 'location'}.get(ent.label_)
                if kind:
                    result.setdefault(kind, []).append(ent.text)
        except (ImportError, OSError):
            pass  # Explicit optional model; deterministic extraction remains available.
    return {k: sorted(set(v)) for k, v in result.items() if v}

def match_watched(watched, candidates, threshold=0.85):
    """Only textual identifiers get fuzzy matching; secrets/numbers require exact match."""
    matches = []
    for kind, expected in watched.items():
        for actual in candidates.get(kind, []):
            score = similarity(expected, actual) if kind in ('email', 'name', 'address') else float(expected == actual)
            if score >= threshold:
                matches.append({'type': kind, 'confidence': round(score, 3),
                                'method': 'exact' if score == 1 else 'fuzzy'})
    return matches

def ml_context_scores(texts):
    """Illustrative local ML classifier + Isolation Forest, trained on synthetic examples only.
    Outputs context likelihood and anomaly flags, NOT proof of PII or a leak.
    """
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.ensemble import IsolationForest
    from sklearn.pipeline import make_pipeline
    training = [
        'customer name: Jane Doe address: 25 Main Street',
        'contact email: test@example.com phone 202-555-0142',
        'password: Demo1234 credit card 4111 1111 1111 1111',
        'account record with address 42 Pine Road',
        'a beautiful day in the park', 'the meeting starts on Monday',
        'a recipe for vegetable soup', 'the book has several chapters',
    ]
    labels = [1, 1, 1, 1, 0, 0, 0, 0]
    model = make_pipeline(TfidfVectorizer(ngram_range=(1, 2)), LogisticRegression(random_state=42))
    model.fit(training, labels)
    vectorizer = TfidfVectorizer()
    X = vectorizer.fit_transform(training).toarray()
    anomaly = IsolationForest(random_state=42, contamination=0.125)
    anomaly.fit(X)
    return [{'pii_context_probability': round(float(p), 3),
             'unusual_pattern': bool(a == -1)}
            for p, a in zip(model.predict_proba(texts)[:, 1],
                            anomaly.predict(vectorizer.transform(texts).toarray()))]
