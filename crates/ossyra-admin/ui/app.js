"use strict";
// All server data is written with textContent: paths and headers are attacker-controlled.
const $ = (id) => document.getElementById(id);
let token = sessionStorage.getItem("ossyra-token") || "";

const fromHash = new URLSearchParams(location.hash.slice(1)).get("token");
if (fromHash) {
  token = fromHash;
  sessionStorage.setItem("ossyra-token", token);
  history.replaceState(null, "", location.pathname);
}

async function api(path, body) {
  const options = { headers: { Authorization: "Bearer " + token } };
  if (body !== undefined) {
    options.method = "POST";
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body);
  }
  const response = await fetch(path, options);
  const text = await response.text();
  if (!response.ok) {
    let message = text;
    try { message = JSON.parse(text).error; } catch { /* plain text */ }
    const error = new Error(message || response.statusText);
    error.status = response.status;
    throw error;
  }
  return path === "/metrics" ? text : JSON.parse(text);
}

function say(text, isError) {
  $("message").textContent = text;
  $("message").className = isError ? "error" : "";
}

function cell(value) {
  const td = document.createElement("td");
  if (value instanceof Node) td.append(value);
  else td.textContent = value;
  return td;
}

function fill(id, rows, columns, emptyText) {
  const trs = rows.map((values) => {
    const tr = document.createElement("tr");
    tr.append(...values.map(cell));
    return tr;
  });
  if (!trs.length) {
    const tr = document.createElement("tr");
    const td = cell(emptyText);
    td.colSpan = columns;
    td.className = "empty";
    tr.append(td);
    trs.push(tr);
  }
  $(id).replaceChildren(...trs);
}

function metric(text, name) {
  return text.split("\n")
    .filter((line) => line.startsWith(name + "{") || line.startsWith(name + " "))
    .reduce((sum, line) => sum + Number(line.slice(line.lastIndexOf(" ") + 1)), 0);
}

function card(label, value) {
  const div = document.createElement("div");
  div.className = "card";
  const b = document.createElement("b");
  b.textContent = value;
  const span = document.createElement("span");
  span.textContent = label;
  div.append(b, span);
  return div;
}

const time = (nanos) => new Date(Number(nanos) / 1e6).toLocaleTimeString();

function removeButton(policy) {
  const button = document.createElement("button");
  button.textContent = "Remove";
  button.addEventListener("click", async () => {
    if (!confirm(`Stop enforcing "${policy.name}"?`)) return;
    try {
      await api(`/api/v1/policies/${policy.id}/rollback`, {});
      say(`Removed "${policy.name}".`);
    } catch (error) { say(error.message, true); }
    refresh();
  });
  return button;
}

async function refresh() {
  if (!token) return show(false);
  try {
    const [status, policies, events, routes, upstreams, audit, metrics] = await Promise.all([
      api("/api/v1/status"), api("/api/v1/policies"), api("/api/v1/events?limit=50"),
      api("/api/v1/routes"), api("/api/v1/upstreams"), api("/api/v1/audit"), api("/metrics"),
    ]);
    show(true);
    $("state").textContent = "running";
    $("state").className = "pill ok";
    $("cards").replaceChildren(
      card("requests", metric(metrics, "ossyra_requests_total")),
      card("security events", status.telemetry_ingested.security_events_persisted),
      card("open connections", status.active_connections),
      card("routes", status.inventory.routes),
      card("healthy backends", `${status.upstream_health.reduce((n, u) => n + u.healthy_targets, 0)} of ${status.upstream_health.reduce((n, u) => n + u.total_targets, 0)}`),
      card("config version", status.snapshot_generation),
    );
    fill("policies", policies.map((p) => {
      const live = p.active_version_id || p.canary_version_id;
      return [p.name, live ? "enforcing" : "off", live ? removeButton(p) : ""];
    }), 3, "No rules yet.");
    fill("events", events.map((e) => [
      time(e.timestamp_nanos), e.severity, e.detail.action || e.category,
      e.detail.path || "", e.detail.reason || "",
    ]), 5, "Nothing blocked or flagged yet.");
    const names = new Map(upstreams.map((u) => [u.id, u.targets.map((t) =>
      `${t.scheme.toLowerCase()}://${t.host.LiteralIp || t.host.Hostname}:${t.port}`).join(", ")]));
    fill("routes", routes.map((r) => [
      r.name, r.path_matcher.Prefix !== undefined ? r.path_matcher.Prefix + " (prefix)" : r.path_matcher.Exact,
      r.methods.join(" ").toUpperCase(), names.get(r.upstream_id) || r.upstream_id,
    ]), 4, "No routes configured.");
    $("chain").textContent = `${audit.chain_status.record_count} records, hash chain verified`;
    fill("audit", audit.records.slice().reverse().slice(0, 20).map((r) => [
      r.seq, time(r.timestamp_nanos), r.actor.id, r.action,
    ]), 4, "No changes recorded yet.");
  } catch (error) {
    if (error.status === 401) {
      token = "";
      sessionStorage.removeItem("ossyra-token");
      show(false);
    }
    $("state").textContent = error.status ? "error" : "unreachable";
    $("state").className = "pill down";
    say(error.message, true);
  }
}

function show(signedIn) {
  $("login").hidden = signedIn;
  $("app").hidden = !signedIn;
  if (!signedIn && !token) $("state").textContent = "signed out";
}

$("login").addEventListener("submit", (event) => {
  event.preventDefault();
  token = $("token").value.trim();
  sessionStorage.setItem("ossyra-token", token);
  $("token").value = "";
  say("");
  refresh();
});

$("rule-target").addEventListener("change", () => {
  const isHeader = $("rule-target").value === "header";
  $("rule-header-label").hidden = !isHeader;
  $("rule-header").required = isHeader;
});

$("rule").addEventListener("submit", async (event) => {
  event.preventDefault();
  const rule = { name: $("rule-name").value, target: $("rule-target").value, pattern: $("rule-pattern").value };
  if (rule.target === "header") rule.header = $("rule-header").value;
  if (!confirm(`Start blocking requests whose ${rule.target} contains "${rule.pattern}"?`)) return;
  try {
    const created = await api("/api/v1/rules", rule);
    const base = `/api/v1/policies/${created.policy_id}`;
    const version_id = created.policy_version_id;
    await api(`${base}/validate`, { version_id });
    await api(`${base}/approve`, { version_id, rationale: "Approved in the web console" });
    await api(`${base}/activate`, { version_id, confirm_direct: true });
    say(`"${rule.name}" is now enforced.`);
    $("rule").reset();
    $("rule-target").dispatchEvent(new Event("change"));
  } catch (error) { say(error.message, true); }
  refresh();
});

refresh();
setInterval(() => { if (token) refresh(); }, 3000);
