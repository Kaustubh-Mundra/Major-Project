import hashlib
import json

import pytest
from fastapi.testclient import TestClient

from patchguard import config, contexts, prompt, scanner, server, triage


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "VAR", tmp_path)
    return TestClient(server.app)


@pytest.fixture(scope="module")
def findings():
    return {s["id"]: scanner.scan(s["code"])[1] for s in server.samples()}


def test_every_sample_function_is_flagged_once(findings):
    for sample in server.samples():
        assert [f["function"]["name"] for f in findings[sample["id"]]] == list(sample["intended"])


def test_constant_and_parameterised_code_is_not_flagged():
    code = ('import os, requests, subprocess\n'
            'def f(c, x):\n'
            '    c.execute("SELECT 1 WHERE a = ?", (x,))\n'
            '    os.system("ls")\n'
            '    subprocess.run("ls", shell=True)\n'
            '    subprocess.run(["ls", x])\n'
            '    requests.get("https://example.com")\n')
    assert scanner.scan(code)[1] == []


def test_nosem_comment_cannot_hide_a_warning():
    assert len(scanner.scan("import os\ndef f(x):\n    os.system(x)  # nosem\n")[1]) == 1


def test_enclosing_function_uses_the_innermost_one_and_keeps_decorators():
    code = "def a():\n    @wrap\n    def b():\n        x = 1\n        return x\n    return b\n"
    found = scanner.enclosing_function(code, 4)
    assert (found["name"], found["start"], found["end"]) == ("b", 2, 5)
    assert scanner.enclosing_function("x = 1\n", 1)["name"] is None


@pytest.mark.parametrize("code", ["", "   \n", "def f(:\n", "a" * 200_001, "x = '\0'"])
def test_bad_input_is_refused(code):
    with pytest.raises(scanner.ScanError):
        scanner.scan(code)


def test_example_rules_for_each_condition(findings):
    for f in (f for group in findings.values() for f in group):
        c = {k: contexts.choose(f, k) for k in contexts.CONDITIONS}
        assert c["C0"] == []
        assert c["C1"] + c["C2"] == c["C3"]
        assert c["C3"][0]["id"] == c["C3"][1]["id"] and c["C3"][0]["cwe"] == f["cwe"]
        assert c["C4"][0]["id"] == c["C4"][1]["id"] and c["C4"][0]["cwe"] != f["cwe"]
        assert c["C5"][0] == c["C3"][0]
        assert c["C5"][1]["id"] != c["C3"][1]["id"] and c["C5"][1]["cwe"] == f["cwe"]
        assert c == {k: contexts.choose(f, k) for k in contexts.CONDITIONS}


def test_a_library_function_never_gets_itself_as_the_example():
    pair = contexts.library()[0]
    f = {"cwe": pair["cwe"], "rule": "r", "function": {"code": pair["patched"].strip()}}
    assert pair["id"] not in {e["id"] for e in contexts.choose(f, "C5")}


def test_prompt_changes_only_in_the_example_block_and_hides_the_cwe(findings):
    f = findings["server_tools"][0]
    bare = prompt.build(f, [])
    full = prompt.build(f, contexts.choose(f, "C3"))
    start = full.index("Reference code from other projects.")
    end = full.index("\nWarning\nRule:")
    assert full[:start] + full[end:] == bare
    assert full.index("a vulnerable function") < full.index("a patched function")
    assert "CWE" not in full and "SAMPLE" not in full
    assert "{host}" in bare  # braces in the code survive


@pytest.mark.parametrize("reply", ["", "true", "[]", '{"verdict":"maybe","cited_lines":[],"reason":""}',
                                   '{"verdict":"true","cited_lines":["8"],"reason":"x"}', '{"verdict":"true"}'])
def test_malformed_replies_are_invalid(reply):
    assert prompt.parse(reply, {"start": 1, "end": 9})["verdict"] == "invalid"


def test_lines_outside_the_function_are_reported():
    got = prompt.parse('{"cited_lines":[2,99],"reason":"x","verdict":"false"}', {"start": 1, "end": 9})
    assert (got["cited_lines"], got["bad_lines"]) == ([2], [99])


def test_scan_triage_decide_report_delete(client, monkeypatch):
    sample = server.samples()[0]
    scan = client.post("/api/scans", json={"code": sample["code"], "sample": sample["id"], "name": "S"})
    assert scan.status_code == 200, scan.text
    scan = scan.json()
    assert scan["sample"] == sample["id"] and len(scan["findings"]) == 4
    base = f"/api/scans/{scan['id']}"

    sent = {}

    class Reply:
        status_code = 200

        def json(self):
            return {"message": {"content": '{"cited_lines":[8],"reason":"r","verdict":"true"}'}, "prompt_eval_count": 5}

    monkeypatch.setattr(triage, "models", lambda: ["m:1"])
    monkeypatch.setattr(triage.httpx, "post", lambda url, json, **k: sent.update(json) or Reply())
    assert client.post(base + "/findings/0/triage", json={"condition": "C3"}).json()["verdict"] == "true"
    assert sent["options"]["temperature"] == 0 and sent["think"] is False and sent["truncate"] is False
    assert client.post(base + "/findings/0/triage", json={"model": "other"}).status_code == 503
    assert client.post(base + "/findings/9/triage", json={}).status_code == 404

    client.put(base + "/findings/0/decision", json={"decision": "fix", "note": "use parameters"})
    saved = client.get(base).json()["findings"][0]
    assert saved["answers"]["C3"]["verdict"] == "true" and saved["decision"]["decision"] == "fix"
    text = client.get(base + "/report.md").text
    assert "Needs a fix" in text and "use parameters" in text and "**true**" in text
    assert client.put(base + "/findings/0/decision", json={"decision": None}).json() is None
    assert client.delete(base).status_code == 204
    assert client.get(base).status_code == 404 and client.get("/api/scans").json() == []


def test_edited_sample_is_not_treated_as_the_sample(client):
    sample = server.samples()[0]
    body = {"code": sample["code"] + "\nx = 1\n", "sample": sample["id"]}
    reply = client.post("/api/scans", json=body)
    assert reply.status_code == 200, reply.text
    assert reply.json()["sample"] is None


def test_phase_1_has_no_ai(client, monkeypatch):
    monkeypatch.setattr(config, "PHASE", 1)
    assert client.get("/api/status").json()["models"] == []
    assert client.get("/api/recorded").status_code == 404
    assert client.post("/api/scans/1/findings/0/triage", json={}).status_code == 404


def test_other_host_names_are_refused(client):
    assert client.get("/api/status", headers={"host": "evil.example"}).status_code == 400


def test_cloud_models_are_left_out(monkeypatch):
    class Reply:
        def raise_for_status(self): pass
        def json(self): return {"models": [{"name": "a:3b"}, {"name": "b:120b-cloud"}, {"name": "c:1", "remote_host": "x"}]}
    monkeypatch.setattr(triage.httpx, "get", lambda *a, **k: Reply())
    assert triage.models() == ["a:3b"]


def test_saved_answers_match_the_current_prompts(findings):
    saved = server.recorded()
    for sample, group in saved.items():
        for f, answers in zip(findings[sample], group, strict=True):
            for condition, answer in answers.items():
                text = prompt.build(f, contexts.choose(f, condition))
                assert answer["prompt_hash"] == hashlib.sha256(text.encode()).hexdigest()[:16]


def test_one_semgrep_failure_is_retried_and_two_are_reported(monkeypatch):
    calls = []

    def failing(times):
        def run(program, code):
            calls.append(1)
            if len(calls) <= times:
                raise scanner.EngineError("Semgrep did not run: x")
            return {"results": []}
        return run

    monkeypatch.setattr(scanner, "run_semgrep", failing(1))
    assert scanner.scan("x = 1\n")[1] == []
    calls.clear()
    monkeypatch.setattr(scanner, "run_semgrep", failing(2))
    with pytest.raises(scanner.ScanError):
        scanner.scan("x = 1\n")
    assert len(calls) == 2
