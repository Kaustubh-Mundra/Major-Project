"""The web server. It listens on this computer only."""
import json
from functools import lru_cache
from typing import Literal

import yaml
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import config, contexts, prompt, scanner, store, study, triage

app = FastAPI(title="PatchGuard", docs_url=None, redoc_url=None, openapi_url=None)
# Stops another website from reaching the app through a look-alike host name.
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "testserver"])


class ScanIn(BaseModel):
    code: str = Field(max_length=config.MAX_CODE_BYTES)
    name: str = Field("Pasted code", max_length=120)
    sample: str | None = None


class TriageIn(BaseModel):
    condition: Literal["C0", "C1", "C2", "C3", "C4", "C5"] = "C3"
    model: str | None = None


class DecisionIn(BaseModel):
    decision: Literal["fix", "dismiss", "later"] | None
    note: str = Field("", max_length=1000)


@lru_cache
def samples():
    items = yaml.safe_load((config.DATA / "samples.yaml").read_text(encoding="utf-8"))
    for item in items:
        item["code"] = (config.DATA / "samples" / item["file"]).read_text(encoding="utf-8")
    return items


@lru_cache
def recorded():
    path = config.DATA / "recorded.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def scan_or_404(scan_id):
    scan = store.get_scan(scan_id)
    if scan is None:
        raise HTTPException(404, "That scan does not exist.")
    return scan


def finding_or_404(scan_id, index):
    findings = scan_or_404(scan_id)["findings"]
    if not 0 <= index < len(findings):
        raise HTTPException(404, "That warning does not exist.")
    return findings[index]


def need_phase_2():
    if config.PHASE < 2:
        raise HTTPException(404, "AI triage is part of phase 2. This server was started for phase 1.")


def need_phase_3():
    if config.PHASE < 3:
        raise HTTPException(404, "The study page is part of phase 3. This server was started for an earlier phase.")


@app.get("/api/study")
def get_study():
    need_phase_3()
    return study.summary()


@app.get("/api/study/warnings/{item_id}")
def get_study_warning(item_id: str):
    need_phase_3()
    found = study.warning(item_id)
    if found is None:
        raise HTTPException(404, "That warning is not available.")
    return found


@app.get("/api/status")
def status():
    return {"phase": config.PHASE, "conditions": contexts.CONDITIONS,
            "models": triage.models() if config.PHASE >= 2 else [], "default_model": config.MODEL,
            "semgrep": bool(scanner.semgrep_path())}


@app.get("/api/samples")
def get_samples():
    return samples()


@app.get("/api/recorded")
def get_recorded():
    need_phase_2()
    return recorded()


@app.get("/api/scans")
def get_scans():
    return store.list_scans()


@app.post("/api/scans")
def new_scan(body: ScanIn):
    try:
        code, findings = scanner.scan(body.code)
    except scanner.ScanError as error:
        raise HTTPException(422, str(error)) from None
    known = {s["id"]: s for s in samples()}
    # Edited sample code is no longer the sample.
    sample = body.sample if body.sample in known and known[body.sample]["code"] == code else None
    return store.get_scan(store.add_scan(body.name, sample, code, findings))


@app.get("/api/scans/{scan_id}")
def one_scan(scan_id: int):
    return scan_or_404(scan_id)


@app.delete("/api/scans/{scan_id}", status_code=204)
def remove_scan(scan_id: int):
    store.delete_scan(scan_id)


@app.get("/api/scans/{scan_id}/findings/{index}/examples/{condition}")
def examples(scan_id: int, index: int, condition: str):
    need_phase_2()
    if condition not in contexts.CONDITIONS:
        raise HTTPException(404, "Unknown condition.")
    finding = finding_or_404(scan_id, index)
    chosen = contexts.choose(finding, condition)
    return {"examples": chosen, "prompt": prompt.build(finding, chosen)}


@app.post("/api/scans/{scan_id}/findings/{index}/triage")
def ask(scan_id: int, index: int, body: TriageIn):
    need_phase_2()
    finding = finding_or_404(scan_id, index)
    try:
        result = triage.run(finding, body.condition, body.model)
    except triage.ModelError as error:
        raise HTTPException(503, str(error)) from None
    store.save_answer(scan_id, index, result)
    return result


@app.put("/api/scans/{scan_id}/findings/{index}/decision")
def decide(scan_id: int, index: int, body: DecisionIn):
    finding_or_404(scan_id, index)
    store.save_decision(scan_id, index, body.decision, body.note)
    return finding_or_404(scan_id, index)["decision"]


@app.get("/api/scans/{scan_id}/report.md", response_class=PlainTextResponse)
def report(scan_id: int):
    scan = scan_or_404(scan_id)
    words = {"fix": "Needs a fix", "dismiss": "Dismissed", "later": "Look at later"}
    out = [f"# PatchGuard report: {scan['name']}", "", f"Scanned {scan['created']}. "
           f"{len(scan['findings'])} warnings. AI answers are suggestions; the decisions are a person's.", ""]
    for f in scan["findings"]:
        out += [f"## Line {f['line']}: {f['title']} ({f['cwe']})", "", f["message"], ""]
        for key, a in sorted(f["answers"].items()):
            out.append(f"- AI, {contexts.CONDITIONS[key].lower()} ({key}, {a['model']}): **{a['verdict']}**. {a['reason']}")
        d = f["decision"]
        out += [f"- Decision: **{words[d['decision']] if d else 'none yet'}**" + (f". {d['note']}" if d and d["note"] else ""), ""]
    return "\n".join(out)


@app.get("/")
def home():
    return FileResponse(config.STATIC / "index.html")


app.mount("/static", StaticFiles(directory=config.STATIC), name="static")
