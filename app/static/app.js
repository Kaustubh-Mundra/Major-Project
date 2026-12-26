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
  $("notice").textContent = preview ? preview.notice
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

function draw() { drawHeader(); drawCode(); drawList(); drawDetail(); }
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
