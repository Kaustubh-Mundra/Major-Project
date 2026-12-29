{
const $ = id => document.getElementById(id);
// The preview page sets window.PATCHGUARD_PREVIEW. The app itself uses the server.
const preview = window.PATCHGUARD_PREVIEW || null;
const S = {status: null, samples: [], recorded: {}, scan: null, pick: 0, phase: 1, cond: "C3", ctx: {}, busy: ""};
const WORD = {true: "Real problem", false: "Likely false alarm", unsure: "Not sure", invalid: "Unreadable answer"};
const SHORT = {true: "real", false: "false alarm", unsure: "unsure", invalid: "unreadable"};
const DECISION = {fix: "Needs a fix", dismiss: "Dismiss", later: "Look later"};
const DONE = {fix: "Needs a fix", dismiss: "Dismissed", later: "Look later"};
const ABOUT = {
  C0: "The model sees only the function and the warning.",
  C1: "The nearest vulnerable example with the same weakness.",
  C2: "The patched version of that same example.",
  C3: "The nearest example with the same weakness, before and after its fix. This is the method being studied.",
  C4: "A before-and-after pair of a different weakness, drawn at random.",
  C5: "The nearest vulnerable example, with the patch of a different example.",
};

// el("p.small", {onclick}, "text", child): text is always added as text, never as HTML.
function el(tag, props, ...kids) {
  const [name, ...cls] = tag.split(".");
  const node = document.createElement(name);
  node.className = cls.join(" ");
  for (const [k, v] of Object.entries(props || {})) k in node ? node[k] = v : node.setAttribute(k, v);
  node.append(...kids.filter(k => k != null && k !== false));
  return node;
}

let toastTimer;
function toast(text) {
  $("toast").textContent = text;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => $("toast").textContent = "", 6000);
}

async function api(path, method = "GET", body) {
  if (preview) return preview.api(path, method, body);
  let reply;
  try {
    reply = await fetch("/api" + path, {method, headers: body ? {"Content-Type": "application/json"} : {}, body: body && JSON.stringify(body)});
  } catch { throw new Error("The PatchGuard server is not answering. Is it still running?"); }
  if (reply.status === 204) return null;
  if (path.endsWith(".md")) return reply.text();
  const data = await reply.json().catch(() => ({}));
  if (!reply.ok) throw new Error(typeof data.detail === "string" ? data.detail : "The server could not read that request.");
  return data;
}

function codeLines(code, start, classOf, onclick) {
  return code.split("\n").map((text, i) => {
    const n = start + i, cls = classOf(n, i);
    return el("div.ln" + (cls ? "." + cls : ""), onclick && cls ? {onclick: () => onclick(n)} : {}, el("i", {}, String(n)), el("span", {}, text || " "));
  });
}

// Lines of a that are not in b, by longest common subsequence.
function changed(a, b) {
  const A = a.split("\n"), B = b.split("\n"), t = Array.from({length: A.length + 1}, () => Array(B.length + 1).fill(0));
  for (let i = A.length - 1; i >= 0; i--) for (let j = B.length - 1; j >= 0; j--)
    t[i][j] = A[i] === B[j] ? t[i + 1][j + 1] + 1 : Math.max(t[i + 1][j], t[i][j + 1]);
  const out = new Set();
  let i = 0, j = 0;
  while (i < A.length) {
    if (j < B.length && A[i] === B[j]) { i++; j++; }
    else if (j < B.length && t[i][j + 1] >= t[i + 1][j]) j++;
    else out.add(i++);
  }
  return out;
}

const sampleOf = () => S.samples.find(s => s.id === S.scan?.sample);
function answer(finding, cond) {
  if (finding.answers[cond]) return finding.answers[cond];
  const saved = S.scan.sample && S.recorded[S.scan.sample]?.[finding.index]?.[cond];
  return saved ? {...saved, recorded: true} : null;
}

function drawHeader() {
  const models = S.status.models;
  $("engine").textContent = S.phase < 2 ? "Semgrep only, no AI" : models.length ? "" : "No local model connected";
  if (S.phase >= 2 && models.length) {
    const select = el("select", {id: "model", ariaLabel: "Model"}, ...models.map(m => el("option", {}, m)));
    select.value = S.model;
    select.onchange = () => S.model = select.value;
    $("engine").replaceChildren(select);
  }
  $("engine").hidden = S.phase === 3;
  $("notice").textContent = S.phase === 3 ? "" : preview ? preview.notice
    : !S.status.semgrep ? "Semgrep is not installed. Run: pip install -r requirements.txt"
    : S.phase >= 2 && !models.length ? "Sample programs show saved answers from a real model run. To check your own code with AI, start Ollama and pull a model, then reload this page." : "";
}

function drawCode() {
  const scanned = !!S.scan;
  $("view").hidden = $("edit").hidden = !scanned;
  $("code").hidden = $("scan").hidden = scanned;
  if (!scanned) return;
  const at = new Map(S.scan.findings.map(f => [f.line, f.index]));
  const top = $("view").scrollTop;
  $("view").replaceChildren(...codeLines(S.scan.code.replace(/\n$/, ""), 1,
    n => at.has(n) ? (S.scan.findings[S.pick]?.line === n ? "on" : "warn") : "", n => choose(at.get(n))));
  $("view").scrollTop = top;
}

function drawList() {
  const found = S.scan?.findings || [];
  $("report").hidden = !S.scan;
  $("count").textContent = !S.scan ? "Warnings" : found.length === 1 ? "1 warning" : found.length + " warnings";
  if (!S.scan) return $("list").replaceChildren(el("p.small", {}, S.busy || "Scan the code to see what Semgrep flags."));
  if (!found.length) return $("list").replaceChildren(el("p", {}, "Semgrep found nothing with these rules. That does not prove the code is safe."));
  $("list").replaceChildren(...found.map(f => {
    const a = S.phase >= 2 && answer(f, S.cond);
    const right = f.decision ? DONE[f.decision.decision] : a ? "AI: " + SHORT[a.verdict] : "";
    return el("button", {ariaPressed: String(f.index === S.pick), onclick: () => choose(f.index)},
      el("b", {}, f.title), el("em", {}, right),
      el("small", {}, `Line ${f.line}${f.function.name ? " in " + f.function.name + "()" : ""}, ${f.cwe}`));
  }));
}

function answerBox(f) {
  const a = answer(f, S.cond), live = S.status.models.length > 0;
  const ask = live && el("button", {disabled: !!S.busy, onclick: () => run([S.cond])}, a && !a.recorded ? "Ask again" : "Ask the model");
  if (S.busy) return el("div.answer", {}, el("strong", {}, "Asking the model"), el("p", {}, S.busy));
  if (!a) return el("div.answer", {}, el("strong", {}, "No AI answer yet"),
    el("p", {}, live ? "The model runs on this computer. The first answer can take a minute or two while it loads. Later ones are faster." : "Start Ollama to get an answer for this code."), ask);
  const intended = S.scan.sample && sampleOf()?.intended[f.function.name];
  return el("div.answer." + a.verdict, {},
    el("strong", {}, WORD[a.verdict]),
    el("p", {}, a.reason || "The reply did not match the required format, so it is not used."),
    a.cited_lines.length > 0 && el("p", {}, "Points to line " + a.cited_lines.join(", ") + "."),
    a.bad_lines.length > 0 && el("p", {}, "Also cites line " + a.bad_lines.join(", ") + ", which is not in this function. Treat this answer with care."),
    a.verdict === "false" && el("p", {}, "This is only a suggestion. Check the code before you dismiss the warning."),
    intended && el("p", {}, `The sample was written to be a ${intended.answer === "true" ? "real problem" : "false alarm"}. ${intended.why}`,
      el("b", {}, a.verdict === intended.answer ? " The model agrees." : " The model does not agree.")),
    el("p.small", {}, `${a.recorded ? "Saved answer from" : "Answer from"} ${a.model}, ${new Date(a.created).toLocaleDateString(undefined, {day: "numeric", month: "short", year: "numeric"})}, ${a.seconds} seconds.`),
    ask);
}

function exampleBox(f) {
  const key = S.scan.id + "/" + f.index + "/" + S.cond, got = S.ctx[key];
  if (!got) {
    api(`/scans/${S.scan.id}/findings/${f.index}/examples/${S.cond}`).then(r => { S.ctx[key] = r; drawDetail(); }, e => toast(e.message));
    return el("div", {}, "Finding examples");
  }
  const ex = got.examples, paired = ex.length === 2 && ex[0].id === ex[1].id;
  return el("div", {}, el("p", {style: "margin-top:0"}, ABOUT[S.cond]),
    el("div.pair", {}, ...ex.map((e, i) => {
      const diff = paired ? changed(e.code, ex[1 - i].code) : new Set();
      return el("div", {}, el("h3", {}, `${e.kind === "vulnerable" ? "Vulnerable" : "Patched"}: ${e.title}`),
        el("p.small", {style: "margin:0"}, `Sample example ${e.id.replace("SAMPLE-", "")}, ${e.cwe}, similarity ${e.similarity.toFixed(2)}`),
        el("div.code", {tabIndex: 0}, ...codeLines(e.code, 1, (_, k) => diff.has(k) ? (i ? "add" : "cut") : "")));
    })),
    el("details", {}, el("summary", {}, "See the exact prompt"), el("pre", {tabIndex: 0}, got.prompt)));
}

function drawDetail() {
  const f = S.scan?.findings[S.pick];
  if (!f) return $("detail").replaceChildren();
  const kids = [el("h2", {}, `${f.title}, line ${f.line}`), el("p.lead", {}, f.message)];
  if (S.phase >= 2) {
    const live = S.status.models.length > 0;
    kids.push(el("h3", {}, "Example shown to the model"),
      el("div.conds", {}, ...Object.entries(S.status.conditions).map(([c, name]) => {
        const a = answer(f, c);
        return el("button", {ariaPressed: String(c === S.cond), onclick: () => { S.cond = c; drawList(); drawDetail(); }}, name, a && ": ", a && el("span." + a.verdict, {}, SHORT[a.verdict]));
      }), live && el("button", {disabled: !!S.busy, onclick: () => run(Object.keys(S.status.conditions))}, "Ask all six")),
      el("div.triage", {}, answerBox(f), exampleBox(f)));
  } else {
    kids.push(el("div.fn", {}, el("h3", {}, f.function.name ? `Function ${f.function.name}()` : "Code around the warning"),
      el("div.code", {tabIndex: 0}, ...codeLines(f.function.code, f.function.start, n => n === f.line ? "on" : ""))));
  }
  const note = el("input", {id: "note", placeholder: "Why? (optional)", value: f.decision?.note || "", maxLength: 1000, ariaLabel: "Note"});
  note.onchange = () => f.decision && decide(f, f.decision.decision, note.value);
  kids.push(el("div.decide", {}, el("h3", {}, "Your decision"),
    el("div.bar", {}, ...Object.entries(DECISION).map(([k, label]) => {
      const on = f.decision?.decision === k;
      return el("button.quiet", {ariaPressed: String(on), onclick: () => decide(f, on ? null : k, note.value)}, label);
    }), note)));
  $("detail").replaceChildren(...kids);
}

// ---- Phase 3: the study. Each part is either filled from a real file or drawn as an empty slot. ----
const LABEL = {true: "Real problem", false: "False alarm", unclear: "Unclear", exposed: "Answer seen, left out"};
const OUTCOME = {
  SUPPORTED: "Matched pairs led to fewer unsafe dismissals than mismatched pairs in this setting.",
  REVERSED: "Matched pairs led to more unsafe dismissals.",
  FLOOR: "Dismissals were too rare to test for a 15-point drop.",
  NOLARGE: "A drop of 15 points or more is unlikely here. Smaller effects are not ruled out.",
  INCONCLUSIVE: "The data do not settle the question.",
  "ESTIMATES ONLY": "Too few real problems were found to run the test, so only estimates are given.",
};
const pct = x => (100 * x).toFixed(1) + "%", pts = x => (100 * x).toFixed(1);
const slot = (title, text) => el("div.slot", {}, el("b", {}, title), el("p", {}, text));

function stages(d) {
  const p = d.plan, n = (d.labels || []).length, of = l => d.labels.filter(x => x === l).length;
  const ran = Object.values(d.runs?.done || {}).reduce((a, b) => a + b, 0), need = (d.runs?.needed || 0) * p.models.length;
  return [
    ["Collect warnings", "done", "Done", `${p.fixes_scanned.toLocaleString()} security fixes scanned. ${p.usable_warnings} usable warnings, ${p.to_label} chosen to label.`],
    ["Label by hand", d.frozen ? "done" : n ? "now" : "", d.frozen ? "Done" : n ? "In progress" : p.dates.label, n ? `${n} labelled: ${of("true")} real, ${of("false")} false alarms.` : `A person decides each one. No AI. Target: ${p.target_true} real and ${p.target_false} false.`],
    ["Freeze the labels", d.frozen ? "done" : "", d.frozen ? "Done" : p.dates.freeze, "After this, no label can change."],
    ["Run the AI models", d.results || (need && ran >= need) ? "done" : ran ? "now" : "", d.results || (need && ran >= need) ? "Done" : ran ? "In progress" : p.dates.run, need ? `${ran.toLocaleString()} of ${need.toLocaleString()} answers.` : `${p.models.length} models answer every warning under six example settings.`],
    ["Analyse", d.results ? "done" : "", d.results ? "Done" : p.dates.analyse, "The statistical test is fixed before labelling starts."],
  ];
}

function bars(d, key, title, note) {
  return el("div", {}, el("h3", {}, title), el("p.small", {style: "margin:0 0 10px"}, note),
    ...Object.entries(S.status.conditions).map(([c, name]) => {
      const x = d.results?.conditions[c], v = x?.[key], ci = x?.[key + "_ci"];
      const row = el("div.bar-row", x ? {title: `${name}: ${pct(v)}, 95% interval ${pct(ci[0])} to ${pct(ci[1])}`, tabIndex: 0} : {},
        el("span", {}, name),
        el("div.track" + (x ? "" : ".empty"), {}, x && el("i", {style: `width:${100 * v}%`}), x && el("u", {style: `left:${100 * ci[0]}%;width:${100 * (ci[1] - ci[0])}%`})),
        el("span", {}, x ? pct(v) : "No data"));
      return row;
    }));
}

function modelTable(d) {
  const names = d.results ? Object.keys(d.results.per_model) : d.plan.models;
  const cell = (m, k, c) => d.results ? pct(d.results.per_model[m][k][c].rate) : "";
  return el("div.scroll", {}, el("table", {},
    el("thead", {}, el("tr", {}, ...["Model", "Real problems dismissed, matched pair", "Same, mismatched pair", "False alarms dismissed, matched pair", "Same, mismatched pair"].map(t => el("th", {scope: "col"}, t)))),
    el("tbody", {}, ...names.map(m => el("tr", {}, el("th", {scope: "row"}, m), ...[["udr", "C3"], ["udr", "C5"], ["bdr", "C3"], ["bdr", "C5"]].map(([k, c]) =>
      el(d.results ? "td" : "td.blank", {}, cell(m, k, c) || "No data")))))));
}

async function openWarning(id) {
  try {
    const w = await api("/study/warnings/" + encodeURIComponent(id));
    const rows = Object.entries(w.answers);
    $("oneWarning").replaceChildren(el("h3", {}, w.rule), el("p.lead", {}, w.message),
      el("p", {}, "Label by a person: ", el("b", {}, LABEL[w.label]), `, ${w.confidence} confidence.`),
      el("div.pair", {}, el("div", {}, el("h3", {}, "Function"), el("div.code", {tabIndex: 0}, ...codeLines(w.function.code, w.function.start, n => n === w.line ? "on" : ""))),
        ...w.references.map(r => el("div", {}, el("h3", {}, r.kind === "vulnerable" ? "Matched pair: vulnerable" : "Matched pair: patched"), el("div.code", {tabIndex: 0}, ...codeLines(r.code, 1, () => ""))))),
      rows.length ? el("div.scroll", {}, el("table", {}, el("thead", {}, el("tr", {}, el("th", {}, "Model"), ...Object.values(S.status.conditions).map(n => el("th", {scope: "col"}, n)))),
        el("tbody", {}, ...rows.map(([m, a]) => el("tr", {}, el("th", {scope: "row"}, m), ...Object.keys(S.status.conditions).map(c => el("td", {title: a[c]?.reason || ""}, a[c] ? SHORT[a[c].verdict] : "No data")))))))
        : slot("No AI answers yet", `The models run on ${S.study.plan.dates.run}.`));
  } catch (e) { toast(e.message); }
}

function drawStudy() {
  const d = S.study, p = d.plan, r = d.results, labels = d.labels || [], total = Math.max(p.to_label, labels.length);
  $("study").replaceChildren(
    el("h2", {}, "Does showing the AI a past fix make it safer?"),
    el("p.lead", {}, r ? "These figures come from the finished study." : "The study is not finished. Each empty slot fills in when its real file arrives."),
    ...d.problems.map(t => el("p.problem", {}, t)),
    el("ol.steps", {}, ...stages(d).map(([name, state, when, text]) => el("li" + (state ? "." + state : ""), {}, el("small", {}, when), el("b", {}, name), el("span", {}, text)))),
    el("div.block", {}, el("h2", {}, "Main result"),
      r ? el("div.slot.full", {}, el("b", {}, OUTCOME[r.outcome] || r.outcome),
          r.outcome === "SUPPORTED" && el("p", {}, "This came " + r.bdr_statement + "."),
          el("p", {}, `Change in unsafe dismissals, mismatched minus matched: ${pts(r.primary.effect)} points (95% interval ${pts(r.primary.ci[0])} to ${pts(r.primary.ci[1])}${r.tested ? `, p ${r.primary.p < .001 ? "< 0.001" : "= " + r.primary.p.toFixed(3)}` : ""}). Based on ${r.n_true} real problems and ${r.n_false} false alarms.`))
        : slot("No result yet", `Planned for ${p.dates.analyse}. This will say whether the matched pair led to fewer real problems being dismissed than the mismatched pair.`)),
    el("div.pair.charts", {}, bars(d, "udr", "Real problems wrongly dismissed", "Lower is safer. Average of the models. The thin line is the 95% interval."),
      bars(d, "bdr", "False alarms correctly dismissed", "Higher saves more work. Average of the models.")),
    el("div.block", {}, el("h2", {}, "Each model"), modelTable(d)),
    el("div.block", {}, el("h2", {}, "Labelled warnings"),
      el("p", {}, labels.length ? Object.keys(LABEL).map(l => [l, labels.filter(x => x === l).length]).filter(x => x[1]).map(([l, n]) => `${LABEL[l]}: ${n}`).join(". ") + `. ${total - labels.length} ${d.frozen ? "were not needed" : "slots empty"}.` : `One square for each of the ${total} warnings. All are empty until labelling starts.`),
      el("div.grid", {role: "img", ariaLabel: `${labels.length} of ${total} warnings labelled`}, ...Array.from({length: total}, (_, i) => el("i" + (labels[i] ? "." + labels[i] : ""), {title: labels[i] ? `Warning ${i + 1}: ${LABEL[labels[i]]}` : ""}))),
      d.warnings ? el("div", {}, el("label", {htmlFor: "pickWarning"}, "Open a warning "),
          el("select", {id: "pickWarning", onchange: e => e.target.value && openWarning(e.target.value)}, el("option", {value: ""}, "Choose one"),
            ...d.warnings.map((w, i) => el("option", {value: w.id}, `${i + 1}. ${w.rule} (${LABEL[w.label]})`))), el("div", {id: "oneWarning"}))
        : slot("Warnings are hidden", "Each warning's code, label and AI answers will open here once the labels are frozen. Showing them earlier could influence the labelling.")));
}

async function loadStudy() {
  try { S.study = await api("/study"); drawStudy(); } catch (e) { toast(e.message); }
}

function draw() {
  const study = S.phase === 3;
  $("study").hidden = !study;
  document.querySelector("main").hidden = $("detail").hidden = study;
  drawHeader();
  if (study) return loadStudy();
  drawCode(); drawList(); drawDetail();
}
function choose(i) { S.pick = i; drawCode(); drawList(); drawDetail(); }

async function decide(f, decision, note) {
  try {
    f.decision = await api(`/scans/${S.scan.id}/findings/${f.index}/decision`, "PUT", {decision, note});
    drawList(); drawDetail();
  } catch (e) { toast(e.message); }
}

async function run(conditions) {
  const scan = S.scan, f = scan.findings[S.pick];
  try {
    for (const [i, condition] of conditions.entries()) {
      S.busy = conditions.length > 1 ? `Example ${i + 1} of ${conditions.length}: ${S.status.conditions[condition].toLowerCase()}` : "The model is reading the function.";
      drawDetail();
      f.answers[condition] = await api(`/scans/${scan.id}/findings/${f.index}/triage`, "POST", {condition, model: S.model});
      if (S.scan === scan) drawList();
    }
  } catch (e) { toast(e.message); }
  S.busy = "";
  drawDetail();
}

async function scan() {
  const s = S.samples.find(x => x.id === $("sample").value);
  $("scan").disabled = true;
  S.busy = "Semgrep is reading the code. This takes a few seconds.";
  drawList();
  try {
    show(await api("/scans", "POST", {code: $("code").value, name: s ? s.title : S.fileName || "Pasted code", sample: s?.id || null}));
  } catch (e) { S.busy = ""; drawList(); toast(e.message); }
  $("scan").disabled = false;
}

function show(result) { S.busy = ""; S.scan = result; S.pick = 0; $("view").scrollTop = 0; draw(); }
function editing() { S.scan = null; draw(); }

function loadSample() {
  const s = S.samples.find(x => x.id === $("sample").value);
  S.fileName = "";
  $("code").value = s ? s.code : "";
  editing();
  s ? scan() : $("code").focus();
}

async function openHistory() {
  try {
    const rows = await api("/scans");
    $("scans").replaceChildren(...rows.map(r => el("div", {},
      el("span", {}, el("b", {}, r.name), el("br"), `${new Date(r.created).toLocaleString()}, ${r.warnings} warnings, ${r.decided} decided`),
      el("button.quiet", {ariaLabel: "Open " + r.name, onclick: async () => {
        const got = await api("/scans/" + r.id);
        $("history").close(); $("code").value = got.code; $("sample").value = got.sample || ""; S.fileName = got.sample ? "" : got.name; show(got);
      }}, "Open"),
      el("button.quiet", {ariaLabel: "Delete " + r.name, onclick: async () => {
        await api("/scans/" + r.id, "DELETE");
        if (S.scan?.id === r.id) editing();
        openHistory();
      }}, "Delete"))));
    if (!rows.length) $("scans").replaceChildren(el("p", {}, "No scans yet."));
    if (!$("history").open) $("history").showModal();
  } catch (e) { toast(e.message); }
}

async function start() {
  try {
    S.status = await api("/status");
    S.samples = await api("/samples");
    S.phase = S.status.phase;
    if (S.phase >= 2) S.recorded = await api("/recorded");
  } catch (e) { return toast(e.message); }
  const have = S.status.models;
  S.model = have.includes(S.status.default_model) ? S.status.default_model : have[0] || null;
  $("phase").append(el("option", {value: 1}, "Phase 1: scan"));
  if (S.phase >= 2) $("phase").append(el("option", {value: 2}, "Phase 2: AI triage"));
  if (S.phase >= 3) $("phase").append(el("option", {value: 3}, "Phase 3: study"));
  S.phase = Math.min(S.phase, 2); // open on the working scanner, with the study one choice away
  $("phase").value = S.phase;
  $("phase").onchange = () => { S.phase = +$("phase").value; draw(); };
  $("sample").append(...S.samples.map(s => el("option", {value: s.id}, "Sample: " + s.title)), el("option", {value: ""}, "My own code"));
  $("sample").onchange = loadSample;
  $("scan").onclick = scan;
  $("edit").onclick = () => { editing(); $("code").focus(); };
  $("upload").onclick = () => $("file").click();
  $("file").onchange = async () => {
    const file = $("file").files[0];
    $("file").value = "";
    if (!file) return;
    if (file.size > 200000) return toast("That file is too large. The limit is 200 KB.");
    $("sample").value = ""; S.fileName = file.name; $("code").value = await file.text();
    editing(); scan();
  };
  $("report").onclick = async () => {
    try { await navigator.clipboard.writeText(await api(`/scans/${S.scan.id}/report.md`)); toast("Report copied as Markdown."); }
    catch (e) { toast(e.message || "The browser blocked copying."); }
  };
  $("showHistory").onclick = openHistory;
  $("closeHistory").onclick = () => $("history").close();
  if (preview) preview.setup(S, $);
  draw();
  loadSample();
}
start();
}
