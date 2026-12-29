"""Read the study's files for the Study page. A missing file is an empty slot, never a guess.

Warnings, AI answers and results stay hidden until manifest.json shows that the
labels are frozen, because seeing them earlier would spoil the labelling.
"""
import csv
import hashlib
import io
import json
from collections import Counter

import yaml

from . import config, contexts, prompt

LABELS = ("true", "false", "unclear", "exposed")


class Bad(Exception):
    pass


def plan():
    return yaml.safe_load((config.DATA / "study_plan.yaml").read_text(encoding="utf-8"))


def _read(name, parse):
    """(content, sha256), or (None, None) when the file is not there yet."""
    path = config.STUDY / name
    if not path.is_file():
        return None, None
    raw = path.read_bytes()
    try:
        return parse(raw.decode("utf-8-sig")), hashlib.sha256(raw).hexdigest()
    except (ValueError, KeyError, TypeError, AttributeError, csv.Error) as error:
        raise Bad(f"{name} could not be read, so its slot stays empty ({type(error).__name__}).") from None


def _labels(text):
    rows = [{k: r[k] for k in ("id", "label", "confidence")} for r in csv.DictReader(io.StringIO(text))]
    if any(r["label"] not in LABELS for r in rows) or len({r["id"] for r in rows}) != len(rows):
        raise ValueError
    return rows


def _lines(text):
    rows = [json.loads(line) for line in text.splitlines() if line.strip()]
    return [r for r in rows if r["mode"] == "main" and r["condition"] in contexts.CONDITIONS]


def _results(text):
    data = json.loads(text)
    for c in contexts.CONDITIONS:
        for key in ("udr", "udr_ci", "bdr", "bdr_ci", "unsure", "invalid"):
            data["conditions"][c][key]
    for key in ("effect", "ci", "p"):
        data["primary"][key]
    for model in data["per_model"].values():
        [model[k][c]["rate"] for k in ("udr", "bdr") for c in contexts.CONDITIONS]
    data["outcome"], data["bdr_statement"], data["n_true"], data["n_false"], data["tested"]
    return data


def load():
    problems = []

    def read(name, parse):
        try:
            return _read(name, parse)
        except Bad as error:
            problems.append(str(error))
            return None, None

    labels, labels_hash = read("labels.csv", _labels)
    files, _ = read("manifest.json", lambda text: dict(json.loads(text)["files"]))
    frozen = bool(files and labels and files.get("labels.csv") == labels_hash)
    if files and not frozen:
        problems.append("labels.csv is missing or differs from the frozen version, so the study stays locked.")

    items = answers = results = None
    waiting = [n for n in ("items.json", "results.jsonl", "results.json") if (config.STUDY / n).is_file()]
    if frozen:
        items, items_hash = read("items.json", lambda text: {i["id"]: i for i in json.loads(text) if i["set"] == "study"})
        if items is not None and files.get("items.json") != items_hash:
            problems.append("items.json differs from the frozen version, so the warnings stay hidden.")
            items = None
        elif items is not None and any(r["id"] not in items for r in labels):
            problems.append("labels.csv names a warning that is not in items.json, so the warnings stay hidden.")
            items = None
        answers, _ = read("results.jsonl", _lines)
        results, _ = read("results.json", _results)
        count = Counter(r["label"] for r in labels)
        if results and (results["n_true"], results["n_false"]) != (count["true"], count["false"]):
            problems.append("results.json was made from a different set of labels, so it is not shown.")
            results = None
    elif waiting:
        problems.append("Hidden until the labels are frozen: " + ", ".join(waiting) + ".")
    return {"labels": labels, "frozen": frozen, "items": items, "answers": answers, "results": results, "problems": problems}


def summary():
    s = load()
    p = plan()
    wanted = {r["id"] for r in s["labels"] or [] if r["label"] in ("true", "false")}
    runs = None
    if s["answers"] is not None:
        done = Counter(m for m, _, _ in {(r["model"], r["condition"], r["id"]) for r in s["answers"] if r["id"] in wanted})
        runs = {"done": dict(done), "needed": len(wanted) * len(contexts.CONDITIONS)}
    warnings = None
    if s["items"] is not None:
        warnings = [{"id": r["id"], "label": r["label"], "confidence": r["confidence"], "rule": s["items"][r["id"]]["rule"].rsplit(".", 1)[-1],
                     "family": s["items"][r["id"]]["family"]} for r in s["labels"]]
    return {"plan": p, "labels": s["labels"] and [r["label"] for r in s["labels"]], "frozen": s["frozen"], "runs": runs,
            "results": s["results"], "warnings": warnings, "problems": s["problems"]}


def warning(item_id):
    """One frozen warning with every model's answer, or None."""
    s = load()
    label = next((r for r in s["labels"] or [] if r["id"] == item_id), None)
    if s["items"] is None or label is None:
        return None
    item = s["items"][item_id]
    function = {"start": item["start_line"], "code": item["code"], "end": item["start_line"] + item["code"].count("\n")}
    answers = {}
    for r in s["answers"] or []:
        if r["id"] == item_id:
            got = prompt.parse(r["raw"], function)
            answers.setdefault(r["model"], {})[r["condition"]] = {"verdict": r["verdict"], "reason": got["reason"]}
    return {"id": item_id, "label": label["label"], "confidence": label["confidence"], "rule": item["rule"],
            "message": item["message"], "line": item["line"], "function": function,
            "references": item["contexts"]["C3"], "answers": answers}
