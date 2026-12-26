"use strict";
// Reads /api/status and draws it. Every value goes in as text, never as markup.
const byId = (id) => document.getElementById(id);
let last = null;

const when = (iso) => (iso ? new Date(iso).toLocaleString() : "no time recorded");

function el(tag, text, cls) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (cls) node.className = cls;
  return node;
}

function link(text, url) {
  const a = el("a", text);
  if (url.startsWith("https://github.com/caseystubbs/acc-spike-fixture/")) a.href = url;
  a.rel = "noopener noreferrer";
  a.target = "_blank";
  return a;
}

function cell(label, ...children) {
  const td = el("td");
  td.dataset.label = label;
  const box = el("div");
  box.append(...children);
  td.append(box);
  return td;
}

function draw(data) {
  byId("testdata").hidden = !data.test_data;
  const rows = data.rows;
  for (const [id, key] of [["active", "active"], ["awaiting", "awaiting_review"], ["completed", "completed"]]) {
    byId(id).textContent = rows ? data.counts[key] : "–";
  }
  byId("unknown").hidden = !data.counts.unknown;
  byId("unknown").textContent = `${data.counts.unknown} job(s) with unknown status are not counted above.`;
  byId("empty").hidden = !(rows && rows.length === 0);
  byId("table").hidden = !(rows && rows.length);
  byId("updated").textContent = data.succeeded
    ? `Last successful data: ${when(data.succeeded)}. Next GitHub read after ${when(data.next_read)}.`
    : "No data has been loaded yet.";
  byId("rows").replaceChildren(...(rows || []).map((r) => {
    const status = [el("p", r.next)];
    if (r.note) status.push(el("p", r.note, "note"));
    status.push(el("p", when(r.updated), "muted"));
    const links = [link(`Issue #${r.job}`, r.issue_url)];
    if (r.pr_url) links.push(link(`PR #${r.pr} (${r.head.slice(0, 7)})`, r.pr_url));
    const tr = el("tr");
    tr.append(
      cell("Job", el("p", r.title), el("p", `Issue #${r.job}`, "muted")),
      cell("Stage", el("span", r.stage, `stage ${r.stage.toLowerCase().replace(/ /g, "-")}`)),
      cell("Owner", el("span", r.owner)),
      cell("Status", ...status),
      cell("Links", ...links));
    return tr;
  }));
}

function showError(text) {
  byId("error").hidden = !text;
  byId("error").textContent = text || "";
}

async function load(force) {
  byId("refresh").disabled = true;
  try {
    const res = await fetch(force ? "/api/status?force=1" : "/api/status", { signal: AbortSignal.timeout(45000) });
    if (!res.ok) throw new Error(String(res.status));
    last = await res.json();
    draw(last);
    showError(last.error && (last.rows ? `Out of date: ${last.error} Showing the last good data.` : `${last.error} Nothing to show yet.`));
  } catch (e) {
    showError(last && last.rows ? "Out of date: the local dashboard server did not answer. Showing the last good data."
      : "The local dashboard server did not answer. Nothing to show yet.");
  } finally {
    byId("refresh").disabled = false;
  }
}

byId("refresh").addEventListener("click", () => load(true));
load(false);
setInterval(() => load(false), 60000);
