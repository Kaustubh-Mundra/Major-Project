"""Build one HTML file that shows the sample programs without a server.

    python tools/build_preview.py preview.html
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from patchguard import config, contexts, prompt, scanner, server, study  # noqa: E402

scans, examples = [], {}
for number, sample in enumerate(server.samples(), 1):
    code, findings = scanner.scan(sample["code"])
    for f in findings:
        for condition in contexts.CONDITIONS:
            chosen = contexts.choose(f, condition)
            examples[f"{number}/{f['index']}/{condition}"] = {"examples": chosen, "prompt": prompt.build(f, chosen)}
        f["answers"], f["decision"] = {}, None
    scans.append({"id": number, "name": sample["title"], "sample": sample["id"], "code": code, "findings": findings})

data = {"status": {"phase": 3, "conditions": contexts.CONDITIONS, "models": [], "default_model": "", "semgrep": True},
        "samples": server.samples(), "recorded": server.recorded(), "scans": scans, "examples": examples,
        # Always the empty page, whatever is in this computer's study folder.
        "study": {"plan": study.plan(), "labels": None, "frozen": False, "runs": None, "results": None, "warnings": None, "problems": []}}
stub = """
window.PATCHGUARD_PREVIEW = (() => {
  const D = %s;
  return {
    notice: "Preview with three sample programs written for this demo. The AI answers are saved from a real run of a local model. They are not study results. Install the app to scan your own code.",
    async api(path, method, body) {
      if (path === "/status") return D.status;
      if (path === "/study") return D.study;
      if (path === "/samples") return D.samples;
      if (path === "/recorded") return D.recorded;
      if (path === "/scans") return D.scans.find(s => s.sample === body.sample);
      if (path.endsWith("/decision")) return body.decision ? {...body} : null;
      const m = path.match(/scans\\/(\\d+)\\/findings\\/(\\d+)\\/examples\\/(C\\d)/);
      return D.examples[m.slice(1).join("/")];
    },
    setup(S, $) {
      $("sample").querySelector("option[value='']").remove();
      for (const id of ["upload", "edit", "report", "showHistory"]) $(id).style.display = "none";
    },
  };
})();
""" % json.dumps(data).replace("</", "<\\/")
page = (config.STATIC / "index.html").read_text(encoding="utf-8")
css = (config.STATIC / "app.css").read_text(encoding="utf-8")
js = (config.STATIC / "app.js").read_text(encoding="utf-8")
about = ("An app preview for reviewing security warnings in Python code. Pick a sample program, choose a Semgrep "
         "warning, and compare a local AI model's saved answers under six example settings, with vulnerable and "
         "patched code side by side. A study page shows the planned steps with empty result slots. White page with a yellow header. Also called static analysis or SAST triage.")
page = page.replace("</title>", f'</title>\n<meta name="claude:search" content="{about}">')
page = page.replace('<link rel="stylesheet" href="/static/app.css">',
                    '<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Manrope:wght@400;600;700;800&display=swap">\n<style>\n' + css + "</style>")
page = page.replace('<script src="/static/app.js"></script>', "<script>" + stub + "</script>\n<script>\n" + js + "</script>")
Path(sys.argv[1]).write_text(page, encoding="utf-8")
