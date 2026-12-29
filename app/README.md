# PatchGuard

PatchGuard scans Python code with Semgrep, then asks an AI model running on your own computer whether each warning is a real problem or a false alarm. The model can be shown a similar vulnerable function and its fix. Whether that helps is the question the research paper tests. **There are no study results yet.**

## Start it on Windows

You need Python 3.11 or newer. Double-click `start.bat`. It creates a virtual environment first, installs the packages inside it, and opens http://127.0.0.1:8000. The first start needs the internet and takes a few minutes.

To do the same by hand, in this folder:

```bat
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python run.py
```

On Linux or macOS, run `sh start.sh`.

## The three phases

| Phase | Demo | Start | State |
|---|---|---|---|
| 1 | Scan code and read each Semgrep warning | `start.bat --phase 1` | Working |
| 2 | AI triage of each warning, with the example pair | `start.bat --phase 2` | Working |
| 3 | The study's steps, labelled warnings and results | `start.bat`, then choose Phase 3 at the top | Page ready, slots empty until the study's files exist |

## Connect an AI model (phase 2)

1. Install [Ollama](https://ollama.com/download).
2. Pull a model. The study plans to use `ollama pull qwen3.5:9b`. On a computer with little memory, a smaller one such as `ollama pull qwen3:4b` runs faster. Very small models tend to call every warning real.
3. Reload the page and pick the model at the top. The first answer is slow while the model loads, so ask for one before a demo.

Without Ollama, the sample programs show saved answers. These are real answers from a local model, marked with its name and date. They show how the app works and say nothing about how good the method is.

## Fill the study page (phase 3)

Copy the study's files into the `study` folder and choose Phase 3 again. [study/README.md](study/README.md) lists each file, the slot it fills and when it is safe to add.

## What each example setting means

| In the app | Study condition |
|---|---|
| No example | C0 |
| Vulnerable example only | C1 |
| Patched example only | C2 |
| Matched pair | C3, the method being studied |
| Pair of a different weakness | C4 |
| Mismatched pair | C5, the main control |

## What differs from the study

The prompt wording, answer format and model settings are copied from the study's `prereg.md`. These parts are simpler here:

- **Examples.** The 18 pairs in `data/library.yaml` were written for this app and are marked as samples. The study uses pairs from real CVE fixes.
- **Similarity.** TF-IDF over code tokens. The study uses an embedding model.
- **Length.** The study matches the length of C4 and C5 to C3. The app does not.
- **Rules.** Six broad rules in `rules/python.yaml`. The study uses a fixed version of Semgrep's own rules.
- **Weaknesses.** Examples match on the exact CWE. The study groups CWEs into families.
- **Comments.** The study strips comments from code. The app sends the function as you wrote it.

**Do not paste the study's candidate warnings into this app until the labels are frozen.** Seeing an AI answer first would spoil the labels.

## Safety

- Submitted code is parsed, never run. A `# nosem` comment cannot hide a warning.
- The server accepts connections from this computer only. Ollama cloud models are left out, so code is not sent away.
- An AI answer never closes a warning. A person decides, and the decision is saved separately.
- Text inside the submitted code can still try to mislead the model.

## Files

`patchguard/scanner.py` runs Semgrep, `contexts.py` picks examples, `prompt.py` holds the prompt, `triage.py` calls Ollama, `store.py` saves to `var/patchguard.db`, `study.py` reads the study's files, and `server.py` is the web server. The page is in `static/`.

Run the tests inside the virtual environment:

```bat
pip install -r requirements-dev.txt
python -m pytest
```

`python tools/record_samples.py` saves new sample answers from your own model. `python tools/build_preview.py` builds a single-page preview.
