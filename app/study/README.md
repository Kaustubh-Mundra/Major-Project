# Study files go here

The app's Study page reads this folder. Every slot on the page stays empty until its file is here. Git ignores everything in this folder except this note, because the repository is public.

| File | Comes from | Fills | When |
|---|---|---|---|
| `labels.csv` | the labelling tool | Label counts | From 1 January |
| `manifest.json` | `scripts/freeze.py 2` | The freeze step | 9 January |
| `items.json` | the restricted folder | The warnings and their code | **Only after the freeze** |
| `results.jsonl` | `study/run_llm.py` | Model progress and each model's answers | 10 to 11 January |
| `results.json` | `study/analyze.py results` | The result, chart and table | 12 January |

**Never open or copy `items.json` before the labels are frozen.** It shows which side of a fix each warning came from. The app also protects against this: it shows no warning, AI answer or result until `manifest.json` is here and its fingerprints match `items.json` and `labels.csv`.
