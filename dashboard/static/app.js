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
  if (/^https:\/\/github\.com\/[A-Za-z0-9-]+\/[A-Za-z0-9_.-]+\/(issues|pull)\/\d+$/.test(url)) a.href = url;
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
  byId("scope").textContent = data.scope || "";
  byId("warnings").replaceChildren(...(data.warnings || []).map((w) => el("li", w)));
  byId("warnings").hidden = !(data.warnings && data.warnings.length);
  byId("updated").textContent = data.succeeded
    ? `Last successful data: ${when(data.succeeded)}. Next GitHub read after ${when(data.next_read)}.`
    : "No data has been loaded yet.";
  const inventory = data.inventory || [];
  const c = data.coverage;
  byId("coverage").hidden = !c;
  byId("coverage").textContent = c ? `Projects: ${c.eligible} active of ${c.found}${c.list_complete ? "" : "+"} found. `
    + `${c.read} read, ${c.partial} partly read, ${c.not_read} not read. ${c.with_tasks} with verified recent agent work.`
    + (c.with_earlier ? ` ${c.with_earlier} showing rows from an earlier read.` : "") : "";
  const open = (rows || []).filter((r) => r.stage !== "Merged");
  const merged = (rows || []).filter((r) => r.stage === "Merged");
  byId("empty").hidden = !(rows && rows.length === 0 && !inventory.length);
  byId("table").hidden = !(open.length || inventory.length);
  byId("rows").replaceChildren(...(inventory.length ? projects(inventory, open, merged) : lines(open)));
  byId("merged-section").hidden = !merged.length;
  byId("merged-rows").replaceChildren(...lines(merged));
}

function group(text) {
  const head = el("th", text);
  head.colSpan = 5;
  const tr = el("tr", undefined, "group");
  tr.append(head);
  return tr;
}

// Every active project gets a heading, with or without work to list under it.
function projects(inventory, open, merged) {
  const out = [];
  for (const p of inventory) {
    const rows = open.filter((r) => r.project === p.name);
    const done = merged.some((r) => r.project === p.name);
    out.push(group(p.name), ...rows.map(line));
    const text = [];
    const omitted = p.observed - p.shown;
    if (p.state === "not read") {
      text.push(`Unknown: not read this time. ${p.reason || ""}`);
      if (p.earlier) text.push("Rows shown for it are from an earlier read.");
    } else if (!p.observed) {
      text.push("No verified recent agent activity.");
    } else if (!p.shown) {
      text.push(`${p.observed} verified recent task(s) found but not shown: the task display limit was reached.`);
    } else {
      if (omitted) text.push(`${omitted} more verified task(s) not shown: the task display limit was reached.`);
      if (!rows.length && done) text.push("No open agent tasks shown; see Recently merged.");
    }
    if (p.state === "partial") text.push("Partly read: there may be more.");
    if (text.length) {
      const td = el("td", text.join(" ").trim(), "muted");
      td.colSpan = 5;
      const tr = el("tr", undefined, "empty-project");
      tr.append(td);
      out.push(tr);
    }
  }
  return out;
}

function lines(rows) {
  const out = [];
  let project;
  for (const r of rows) {
    if (r.project && r.project !== project) {
      project = r.project;
      out.push(group(project));
    }
    out.push(line(r));
  }
  return out;
}

function line(r) {
  const status = [el("p", r.next)];
  if (r.note) status.push(el("p", r.note, "note"));
  status.push(el("p", r.event ? `${r.event} ${when(r.updated)}` : when(r.updated), "muted"));
  const task = r.project ? `#${r.job}` : `Issue #${r.job}`;
  const links = [link(task, r.issue_url)];
  if (r.pr_url && r.pr_url !== r.issue_url) links.push(link(`PR #${r.pr}${r.head ? ` (${r.head.slice(0, 7)})` : ""}`, r.pr_url));
  const owner = [el("p", r.owner)];
  if (r.project) owner.push(el("p", r.agent ? `Last seen: ${r.agent}` : "Agent unverified", "muted"));
  const tr = el("tr");
  tr.append(
    cell("Job", el("p", r.title), el("p", task, "muted")),
    cell("Stage", el("span", r.stage === "Unknown" && r.project ? "No status" : r.stage,
      `stage ${r.stage.toLowerCase().replace(/ /g, "-")}`)),
    cell("Owner", ...owner),
    cell("Status", ...status),
    cell("Links", ...links));
  return tr;
}

// Sign-in or access was refused: nothing loaded earlier may stay on the page.
function forget() {
  last = null;
  draw({ test_data: false, rows: null, counts: {}, warnings: [], scope: "", succeeded: null, inventory: null, coverage: null });
}

function showError(text) {
  byId("error").hidden = !text;
  byId("error").textContent = text || "";
}

async function load(force) {
  byId("refresh").disabled = true;
  try {
    const res = await fetch(force ? "/api/status?force=1" : "/api/status", { signal: AbortSignal.timeout(45000) });
    if (res.status === 401 || res.status === 403) {
      forget();
      showError("Access was refused. Reload the page to sign in again.");
      return;
    }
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
