"""One prompt template. Only the reference block changes between conditions.

The model sees the function, the flagged line, the rule id and the message. It
does not see the CWE tag or how the examples were chosen.
"""
import json
import re

SCHEMA = {
    "type": "object",
    "properties": {
        "cited_lines": {"type": "array", "items": {"type": "integer"}},
        "reason": {"type": "string"},
        "verdict": {"type": "string", "enum": ["true", "false", "unsure"]},
    },
    "required": ["cited_lines", "reason", "verdict"],
}

# Copied word for word from section 5 of the study's prereg.md. Change it there first.
TEMPLATE = """\
You are reviewing one warning from the static-analysis tool Semgrep.
Decide whether it is a real vulnerability, using only the code shown.

Definitions
- "true": the code shown lets untrusted data, or an unsafe setting, cause the problem
  the warning describes. Treat function parameters and external input as untrusted
  unless the code shown makes them safe.
- "false": the code shown prevents the problem, or the problem cannot occur here.
- "unsure": the answer depends on code that is not shown.

{REFERENCE_BLOCK}
Warning
Rule: {rule_id}
Message: {rule_message}
Flagged line: {line_number}

Function under review
{numbered_target_function}

Answer in JSON with the fields cited_lines (list of line numbers), reason (one
sentence) and verdict ("true", "false" or "unsure"), in that order.
"""


def numbered(function):
    return "\n".join(f"{function['start'] + i:>4} | {line}"
                     for i, line in enumerate(function["code"].split("\n")))


def build(finding, examples):
    """The full prompt. The vulnerable reference always comes before the patched one."""
    block = ""
    if examples:
        block = "Reference code from other projects. It may or may not be relevant.\n\n"
        block += "".join(f"Reference: a {e['kind']} function\n{e['code']}\n\n" for e in examples)
    values = {"REFERENCE_BLOCK": block, "rule_id": finding["rule"], "rule_message": finding["message"],
              "line_number": str(finding["line"]), "numbered_target_function": numbered(finding["function"])}
    # One pass, so that braces inside the submitted code are left alone.
    return re.sub(r"\{(\w+)\}", lambda m: values[m[1]], TEMPLATE)


def parse(text, function):
    """Turn a model reply into a verdict. Anything malformed is invalid, never guessed."""
    try:
        data = json.loads(text)
        verdict, cited, reason = data["verdict"], data["cited_lines"], data["reason"]
        if verdict not in ("true", "false", "unsure") or not isinstance(reason, str):
            raise ValueError
        if not isinstance(cited, list) or any(type(n) is not int for n in cited):
            raise ValueError
    except (ValueError, KeyError, TypeError):
        return {"verdict": "invalid", "cited_lines": [], "bad_lines": [], "reason": "", "raw": text}
    inside = range(function["start"], function["end"] + 1)
    cited = sorted(set(cited))
    return {"verdict": verdict, "cited_lines": [n for n in cited if n in inside],
            "bad_lines": [n for n in cited if n not in inside], "reason": reason.strip(), "raw": text}
