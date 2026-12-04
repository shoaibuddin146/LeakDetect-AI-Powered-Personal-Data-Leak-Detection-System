"""Local experimental classifiers. Synthetic training only; not validated on real breaches."""
from functools import lru_cache

TRAIN = [
 ('customer name Jane Doe email test@example.com',1),
 ('account holder address 25 Main Street',1),
 ('phone number 202-555-0142 was exposed',1),
 ('payment card 4111 1111 1111 1111',1),
 ('social security number 123-45-6789',1),
 ('a weather forecast for tomorrow',0),
 ('the meeting is scheduled for next week',0),
 ('the recipe includes flour and water',0),
 ('a garden full of colorful flowers',0),
 ('a short article about astronomy',0),
]

@lru_cache(maxsize=1)
def trained():
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.ensemble import IsolationForest
    texts, labels = zip(*TRAIN)
    vec = TfidfVectorizer(ngram_range=(1,2))
    x = vec.fit_transform(texts)
    clf = LogisticRegression(random_state=42, max_iter=500).fit(x, labels)
    anomaly = IsolationForest(random_state=42, contamination=0.15).fit(x.toarray())
    return vec, clf, anomaly

def assess(text, classifier=True, isolation=True):
    vec, clf, anomaly = trained()
    x = vec.transform([text[:4000]])
    result = {}
    if classifier:
        result['pii_context_probability'] = round(float(clf.predict_proba(x)[0,1]), 3)
    if isolation:
        result['anomaly_flag'] = bool(anomaly.predict(x.toarray())[0] == -1)
    return result
