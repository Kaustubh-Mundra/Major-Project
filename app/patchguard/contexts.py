"""Choose the example code for each of the six study conditions, C0 to C5.

Similarity here is TF-IDF cosine over code tokens, so the app needs no extra
model. The study freezes a real embedding model; replace similarity() then.
"""
import hashlib
import math
import random
import re
from collections import Counter
from functools import lru_cache

import yaml

from . import config

CONDITIONS = {
    "C0": "No example",
    "C1": "Vulnerable example only",
    "C2": "Patched example only",
    "C3": "Matched pair",
    "C4": "Pair of a different weakness",
    "C5": "Mismatched pair",
}


@lru_cache
def library():
    return yaml.safe_load((config.DATA / "library.yaml").read_text(encoding="utf-8"))


def tokens(code):
    words = re.findall(r"[A-Za-z]+|\d+|[^\sA-Za-z\d]", code.replace("_", " "))
    words = [w.lower() for w in words]
    return words + [a + " " + b for a, b in zip(words, words[1:])]


@lru_cache
def _idf():
    docs = [set(tokens(p["vulnerable"])) for p in library()]
    counts = Counter(t for d in docs for t in d)
    return {t: math.log((1 + len(docs)) / (1 + n)) + 1 for t, n in counts.items()}, math.log(1 + len(docs)) + 1


def _vector(code):
    idf, unseen = _idf()
    return {t: n * idf.get(t, unseen) for t, n in Counter(tokens(code)).items()}


def similarity(a, b):
    va, vb = _vector(a), _vector(b)
    dot = sum(w * vb.get(t, 0) for t, w in va.items())
    size = math.sqrt(sum(w * w for w in va.values()) * sum(w * w for w in vb.values()))
    return dot / size if size else 0.0


def choose(finding, condition):
    """Return the examples for one warning under one condition."""
    if condition not in CONDITIONS:
        raise ValueError(condition)
    code = finding["function"]["code"]

    def half(pair, kind):
        return {"kind": kind, "id": pair["id"], "cwe": pair["cwe"], "title": pair["title"],
                "code": pair[kind].rstrip("\n"), "similarity": round(similarity(code, pair["vulnerable"]), 3)}

    if condition == "C0":
        return []
    # Leave out a pair that is the submitted function itself.
    pool = [p for p in library() if code.strip() not in (p["vulnerable"].strip(), p["patched"].strip())]
    same = sorted((p for p in pool if p["cwe"] == finding["cwe"]),
                  key=lambda p: (-similarity(code, p["vulnerable"]), p["id"]))
    if condition == "C4":
        others = [p for p in pool if p["cwe"] != finding["cwe"]]
        key = hashlib.sha256(f"{config.SAMPLING_SEED}|{finding['rule']}|{code}".encode()).hexdigest()
        pair = random.Random(key).choice(others)
        return [half(pair, "vulnerable"), half(pair, "patched")]
    nearest = same[0]
    if condition == "C1":
        return [half(nearest, "vulnerable")]
    if condition == "C2":
        return [half(nearest, "patched")]
    if condition == "C3":
        return [half(nearest, "vulnerable"), half(nearest, "patched")]
    return [half(nearest, "vulnerable"), half(same[1], "patched")]
