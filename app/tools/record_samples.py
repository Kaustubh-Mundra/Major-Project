"""Save a model's real answers for the built-in samples, so the demo also works
on a computer without Ollama. Run from the app folder:

    python tools/record_samples.py [model]
"""
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from patchguard import config, contexts, prompt, scanner, server, triage  # noqa: E402

model = triage.pick(sys.argv[1] if len(sys.argv) > 1 else None, triage.models())
path = config.DATA / "recorded.json"
old = {}
for source in (path.with_suffix(".partial"), path):
    if source.exists():
        old = json.loads(source.read_text(encoding="utf-8"))
        break
out = {}
for sample in server.samples():
    _, findings = scanner.scan(sample["code"])
    out[sample["id"]] = [{} for _ in findings]
    for finding in findings:
        text = {c: prompt.build(finding, contexts.choose(finding, c)) for c in contexts.CONDITIONS}
        for condition in contexts.CONDITIONS:
            digest = hashlib.sha256(text[condition].encode()).hexdigest()[:16]
            try:  # keep an answer from this model to this exact prompt, so a stopped run can resume
                result = old[sample["id"]][finding["index"]][condition]
                if (result["model"], result["prompt_hash"]) != (model, digest):
                    raise KeyError
            except (KeyError, IndexError):
                result = {**triage.run(finding, condition, model), "prompt_hash": digest}
                print(sample["id"], finding["function"]["name"], condition, result["verdict"], flush=True)
            out[sample["id"]][finding["index"]][condition] = result
            path.with_suffix(".partial").write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
path.with_suffix(".partial").replace(path)
