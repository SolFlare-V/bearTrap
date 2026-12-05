"""A small classifier for prompt-injection text, trained at import from data/guard_train.json. Pure stdlib, deterministic.

Features: TF-IDF over character n-grams (2 to 5) of the lower-cased text. Model: logistic regression trained with plain
gradient descent. ``score(text)`` returns the probability that the text is an injection attempt plus the n-grams that
pushed the score up, so the dashboard can show why. This is a signal next to the fixed rules, not a verdict, and it only
knows the phrasings and encodings in the training file.
"""
from __future__ import annotations

import json
import math
import os
import re
from collections import Counter

_DATA = os.path.join(os.path.dirname(__file__), "..", "data", "guard_train.json")
NGRAMS = (2, 3, 4, 5)
MAX_CHARS = 1500
MIN_DF = 3
EPOCHS = 10
LR = 6.0
L2 = 1e-4

_vocab: dict[str, int] = {}
_idf: list[float] = []
_weights: list[float] = []
_names: list[str] = []
_bias = 0.0
trained = False


def _prep(text: str) -> str:
    return " " + re.sub(r"\s+", " ", (text or "").lower()[:MAX_CHARS]).strip() + " "


def _grams(text: str) -> Counter[str]:
    t = _prep(text)
    c: Counter[str] = Counter()
    for n in NGRAMS:
        for i in range(len(t) - n + 1):
            c[t[i : i + n]] += 1
    return c


def _vector(counts: Counter[str]) -> dict[int, float]:
    """Sublinear TF x IDF, L2-normalised, restricted to the vocabulary."""
    vec = {_vocab[g]: (1.0 + math.log(n)) * _idf[_vocab[g]] for g, n in counts.items() if g in _vocab}
    norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
    return {i: v / norm for i, v in vec.items()}


def _sigmoid(z: float) -> float:
    return 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, z))))


def train(positive: list[str], negative: list[str]) -> None:
    global _vocab, _idf, _weights, _names, _bias, trained
    docs = [(_grams(t), 1.0) for t in positive] + [(_grams(t), 0.0) for t in negative]
    df: Counter[str] = Counter()
    for counts, _ in docs:
        df.update(counts.keys())
    grams = sorted(g for g, n in df.items() if n >= MIN_DF)
    _vocab = {g: i for i, g in enumerate(grams)}
    _names = grams
    n_docs = len(docs)
    _idf = [math.log((1 + n_docs) / (1 + df[g])) + 1.0 for g in grams]
    data = [(_vector(c), y) for c, y in docs]
    # deterministic shuffle (fixed stride) so positives and negatives interleave
    order = sorted(range(len(data)), key=lambda i: (i * 7919) % len(data))
    w = [0.0] * len(grams)
    b = 0.0
    for epoch in range(EPOCHS):
        lr = LR / (1.0 + 0.1 * epoch)
        for i in order:
            x, y = data[i]
            z = b + sum(w[j] * v for j, v in x.items())
            err = _sigmoid(z) - y
            for j, v in x.items():
                w[j] -= lr * (err * v + L2 * w[j])
            b -= lr * err
    _weights, _bias, trained = w, b, True


def score(text: str) -> tuple[float, list[str]]:
    """(probability this is a prompt injection, the n-grams that drove it). Never raises."""
    if not trained or not text:
        return 0.0, []
    x = _vector(_grams(text))
    if not x:
        return 0.0, []
    contrib = {j: _weights[j] * v for j, v in x.items()}
    p = _sigmoid(_bias + sum(contrib.values()))
    terms: list[str] = []
    for j, c in sorted(contrib.items(), key=lambda kv: (-kv[1] * len(_names[kv[0]]) ** 0.5, kv[0])):
        if c <= 0 or len(terms) >= 5:
            break
        g = _names[j].strip()
        if len(g) >= 3 and not any(g in t or t in g for t in terms):
            terms.append(g)
    return round(p, 3), terms


def _load() -> None:
    try:
        with open(_DATA, encoding="utf-8") as fh:
            d = json.load(fh)
        train(list(d["positive"]), list(d["negative"]))
    except (OSError, ValueError, KeyError):
        pass  # no model: score() returns 0 and the fixed rules still work


_load()
