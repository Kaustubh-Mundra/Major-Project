"""Run Semgrep on submitted code. The code is parsed, never executed."""
import ast
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from . import config


class ScanError(Exception):
    pass


def semgrep_path():
    beside = Path(sys.executable).parent / ("semgrep.exe" if os.name == "nt" else "semgrep")
    return str(beside) if beside.exists() else shutil.which("semgrep")


def enclosing_function(code, line):
    """Innermost function holding the line, or a window around it at module level."""
    best = None
    for node in ast.walk(ast.parse(code)):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = min([node.lineno] + [d.lineno for d in node.decorator_list])
            if start <= line <= node.end_lineno and (best is None or start >= best[1]):
                best = (node.name, start, node.end_lineno)
    lines = code.splitlines()
    if best is None:
        best = (None, max(1, line - 10), min(len(lines), line + 10))
    name, start, end = best
    return {"name": name, "start": start, "end": end, "code": "\n".join(lines[start - 1:end])}


class EngineError(ScanError):
    """Semgrep itself failed. The submitted code is not the cause."""


def run_semgrep(program, code):
    with tempfile.TemporaryDirectory(prefix="patchguard-", ignore_cleanup_errors=True) as folder:
        target = Path(folder) / "submitted.py"
        target.write_text(code, encoding="utf-8", newline="\n")
        command = [
            program, "scan", "--json", "--quiet", "--metrics=off", "--disable-version-check",
            "--disable-nosem",  # a comment in the code must not hide a warning
            "--no-git-ignore", "--config", str(config.RULES), str(target),
        ]
        # A temp folder per scan: on Windows, about 1 scan in 12 failed when
        # Semgrep's engine used the shared one.
        env = {**os.environ, "PYTHONUTF8": "1", "TEMP": folder, "TMP": folder, "TMPDIR": folder,
               # Scans running at once must not write the same settings file.
               "SEMGREP_SETTINGS_FILE": str(Path(folder) / "settings.yml")}
        try:
            done = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, encoding="utf-8",
                                  errors="replace", timeout=config.SCAN_TIMEOUT, env=env, cwd=folder)
        except subprocess.TimeoutExpired:
            raise ScanError("Semgrep took too long and was stopped.") from None
    try:
        output = json.loads(done.stdout)
    except json.JSONDecodeError:
        raise EngineError("Semgrep did not run: " + (done.stderr.strip()[-400:] or "no output")) from None
    if done.returncode not in (0, 1):
        raise EngineError("Semgrep reported an error: " + json.dumps(output.get("errors"))[:400])
    return output


def scan(code):
    if len(code.encode("utf-8", "replace")) > config.MAX_CODE_BYTES:
        raise ScanError("That file is too large. The limit is 200 KB.")
    if not code.strip():
        raise ScanError("There is no code to scan.")
    code = code.replace("\r\n", "\n").replace("\r", "\n").replace("\f", " ")
    try:
        ast.parse(code)
    except (SyntaxError, ValueError, RecursionError) as error:
        line = getattr(error, "lineno", None)
        where = f" near line {line}" if line else ""
        raise ScanError(f"This is not valid Python{where}. PatchGuard reads Python for now.") from None
    program = semgrep_path()
    if not program:
        raise ScanError("Semgrep is not installed. Run: pip install -r requirements.txt")

    try:
        output = run_semgrep(program, code)
    except EngineError:  # rare on Windows, and a second run nearly always works
        output = run_semgrep(program, code)

    findings, seen = [], set()
    for item in sorted(output["results"], key=lambda r: (r["start"]["line"], r["check_id"])):
        rule = item["check_id"].rsplit(".", 1)[-1]
        line = item["start"]["line"]
        if (rule, line) in seen:
            continue
        seen.add((rule, line))
        meta = item["extra"]["metadata"]
        findings.append({
            "index": len(findings), "rule": rule, "title": meta["title"], "cwe": meta["cwe"],
            "severity": item["extra"]["severity"], "message": item["extra"]["message"],
            "line": line, "end_line": item["end"]["line"],
            "function": enclosing_function(code, line),
        })
    return code, findings
