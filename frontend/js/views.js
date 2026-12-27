import { api, session } from "/js/api.js";
import { badge, closeDrawer, el, facts, guard, openDrawer, select, table, when } from "/js/ui.js";

const SEVERITIES = ["info", "low", "medium", "high", "critical"];
const COLORS = { info: "#8b99b0", low: "#5aa9ff", medium: "#f2c94c", high: "#ff9447", critical: "#ff5d6c" };
const canWrite = () => session.role !== "viewer";
const isAdmin = () => session.role === "admin";
const panel = (title, ...content) => el("div", { class: "panel" }, el("h3", {}, title), ...content);
const card = (label, value, cls = "") => el("div", { class: "card" }, el("b", { class: cls }, String(value)), el("span", {}, label));

let charts = [];
export function destroyCharts() { charts.forEach((c) => c.destroy()); charts = []; }
// Call only after the page is in the document: Chart.js needs a visible canvas.
export function drawCharts(root) {
  root.querySelectorAll("canvas").forEach((canvas) => charts.push(new window.Chart(canvas, canvas.chartConfig)));
}

function chart(title, type, labels, values, colors = "#22d3ee") {
  if (!window.Chart) return panel(title, el("p", {}, "Chart.js is missing: see frontend/vendor in the README."));
  if (!values.some(Boolean)) return panel(title, el("p", {}, "No data in this period."));
  const canvas = el("canvas", { role: "img", "aria-label": title });
  const node = panel(title, el("div", { class: "chart" }, canvas));
  canvas.chartConfig = {
    type,
    data: { labels, datasets: [{ data: values, backgroundColor: colors, borderColor: type === "line" ? colors : "#141b29", tension: 0.2 }] },
    options: {
      animation: false, maintainAspectRatio: false, color: "#d9e1ee",
      plugins: { legend: { display: type === "doughnut", position: "right" } },
      scales: type === "doughnut" ? {} : {
        x: { ticks: { color: "#8b99b0" }, grid: { color: "#29344a" } },
        y: { beginAtZero: true, ticks: { color: "#8b99b0", precision: 0 }, grid: { color: "#29344a" } },
      },
    },
  };
  return node;
}

// The server groups by UTC hour; fill the empty hours and label in local time.
function timeline(title, rows, hours) {
  const counts = new Map(rows);
  const labels = [], values = [];
  for (let i = hours - 1; i >= 0; i--) {
    const time = new Date(Date.now() - i * 3600_000);
    time.setUTCMinutes(0, 0, 0);
    const key = time.toISOString().slice(0, 13).replace("T", " ");
    labels.push(time.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }));
    values.push(counts.get(key) || 0);
  }
  return chart(title, "line", labels, values);
}

const severityChart = (title, rows) => chart(title, "doughnut",
  rows.map((r) => r[0]), rows.map((r) => r[1]), rows.map((r) => COLORS[r[0]]));

export async function overview() {
  const s = await api("/stats");
  return [
    el("div", { class: "cards" },
      card("Total events", s.events_total), card("Events, last minute", s.events_last_minute),
      card("Total alerts", s.alerts_total), card("Open critical", s.open_critical, "critical"),
      card("Open high", s.open_high, "high"), card("Endpoints connected", s.agents_connected, "connected"),
      card("Endpoints disconnected", s.agents_disconnected, "disconnected")),
    el("div", { class: "grid" }, timeline("Events per hour (24 h)", s.event_timeline, s.hours),
      severityChart("Event severity (24 h)", s.event_severity)),
    panel("Recent incidents", table(["#", "Title", "Severity", "Status"],
      s.recent_incidents.map((i) => ({ item: i, cells: [i.id, i.title, badge(i.severity), badge(i.status)] })),
      guard((i) => showIncident(i.id)))),
  ];
}

const eventFilter = { q: "", severity: "", hostname: "", paused: false, before_id: null };
export const eventsPaused = () => eventFilter.paused || eventFilter.before_id !== null;

export async function events(refresh) {
  const params = new URLSearchParams({ limit: 100 });
  for (const key of ["q", "severity", "hostname", "before_id"]) if (eventFilter[key]) params.set(key, eventFilter[key]);
  const [rows, agents] = await Promise.all([api(`/events?${params}`), api("/agents")]);
  const change = (key, value) => { eventFilter[key] = value; eventFilter.before_id = null; refresh(); };
  const search = el("input", { placeholder: "Search message, user or IP", value: eventFilter.q, maxlength: 100,
    onchange: () => change("q", search.value) });
  return [
    el("div", { class: "bar" }, search,
      select("severities", SEVERITIES, eventFilter.severity, (v) => change("severity", v)),
      select("hosts", [...new Set(agents.map((a) => a.hostname))], eventFilter.hostname, (v) => change("hostname", v)),
      el("button", { onclick: () => { eventFilter.paused = !eventFilter.paused; refresh(); } },
        eventFilter.paused ? "Resume live" : "Pause"),
      eventFilter.before_id && el("button", { onclick: () => { eventFilter.before_id = null; refresh(); } }, "Newest"),
      rows.length === 100 && el("button", { onclick: () => { eventFilter.before_id = rows.at(-1).id; refresh(); } }, "Older")),
    table(["Time", "Host", "Type", "Severity", "User", "Source IP", "Message"],
      rows.map((e) => ({ item: e, cells: [when(e.timestamp), e.hostname, e.event_type, badge(e.severity),
        e.username || "-", e.source_ip || "-", el("td", { class: "message" }, e.message)] })),
      guard((e) => showEvent(e.id))),
  ];
}

async function showEvent(id) {
  const e = await api(`/events/${id}`);
  openDrawer(`Event ${e.id}`,
    facts([["Time", when(e.timestamp)], ["Received", when(e.received_at)], ["Host", e.hostname],
      ["System", e.operating_system], ["Source", e.source], ["Event code", e.source_event_code],
      ["Type", e.event_type], ["Category", e.category], ["Severity", badge(e.severity)],
      ["User", e.username], ["Source IP", e.source_ip], ["Destination IP", e.destination_ip]]),
    el("h3", {}, "Raw message"), el("pre", {}, e.message),
    el("h3", {}, "Normalized data"), el("pre", {}, JSON.stringify(e.normalized_data, null, 2)));
}

const alertFilter = { status: "", severity: "" };
export async function alerts(refresh) {
  const params = new URLSearchParams({ limit: 200 });
  for (const [key, value] of Object.entries(alertFilter)) if (value) params.set(key, value);
  const rows = await api(`/alerts?${params}`);
  const change = (key, value) => { alertFilter[key] = value; refresh(); };
  return [
    el("div", { class: "bar" },
      select("statuses", ["new", "acknowledged", "investigating", "resolved", "false_positive"], alertFilter.status, (v) => change("status", v)),
      select("severities", SEVERITIES, alertFilter.severity, (v) => change("severity", v))),
    table(["#", "Detected", "Severity", "Rule", "Title", "Status", "Incident"],
      rows.map((a) => ({ item: a, cells: [a.id, when(a.detected_at), badge(a.severity), a.rule, a.title,
        badge(a.status), a.incident_id ? `#${a.incident_id}` : "-"] })),
      guard((a) => showAlert(a.id))),
  ];
}

const NEXT_ALERT = {
  new: ["acknowledged", "investigating", "resolved", "false_positive"],
  acknowledged: ["investigating", "resolved", "false_positive"],
  investigating: ["resolved", "false_positive"],
  resolved: ["investigating"], false_positive: ["investigating"],
};

function noteForm(path, reload, label = "Add note", field = "body") {
  const input = el("textarea", { maxlength: field === "reference" ? 500 : 4000, "aria-label": label, placeholder: label });
  return el("div", {}, input, el("button", { onclick: guard(async () => {
    if (!input.value.trim()) return;
    await api(path, { method: "POST", body: { [field]: input.value } });
    await reload();
  }) }, label));
}

async function showAlert(id) {
  const a = await api(`/alerts/${id}`);
  const reload = () => showAlert(id);
  const title = el("input", { value: a.title, maxlength: 200, "aria-label": "Incident title" });
  openDrawer(`Alert ${a.id}`,
    el("strong", {}, a.title),
    facts([["Rule", a.rule], ["Severity", badge(a.severity)], ["Status", badge(a.status)],
      ["Detected", when(a.detected_at)], ["Description", a.description]]),
    canWrite() && el("div", { class: "bar" }, NEXT_ALERT[a.status].map((s) => el("button", { onclick: guard(async () => {
      await api(`/alerts/${id}`, { method: "PATCH", body: { status: s } });
      await reload();
    }) }, `Mark ${s.replace("_", " ")}`))),
    a.incident_id
      ? el("button", { onclick: guard(() => showIncident(a.incident_id)) }, `Open incident #${a.incident_id}`)
      : canWrite() && el("div", { class: "bar" }, title, el("button", { onclick: guard(async () => {
        const incident = await api("/incidents", { method: "POST",
          body: { title: title.value, severity: a.severity, alert_ids: [a.id] } });
        await showIncident(incident.id);
      }) }, "Create incident")),
    el("h3", {}, `Related events (${a.events.length})`),
    a.events.map((e) => el("pre", {}, `${when(e.timestamp)}  ${e.hostname}  ${e.event_type}\n${e.raw_message}`)),
    el("h3", {}, "Investigation notes"), el("pre", {}, a.investigation_notes || "No notes."),
    canWrite() && noteForm(`/alerts/${id}/notes`, reload));
}

export async function incidents() {
  const rows = await api("/incidents?limit=200");
  return [table(["#", "Created", "Severity", "Status", "Title"],
    rows.map((i) => ({ item: i, cells: [i.id, when(i.created_at), badge(i.severity), badge(i.status), i.title] })),
    guard((i) => showIncident(i.id)))];
}

const NEXT_INCIDENT = { open: ["investigating", "resolved"], investigating: ["resolved"], resolved: ["investigating", "closed"], closed: [] };

async function showIncident(id) {
  const i = await api(`/incidents/${id}`);
  const reload = () => showIncident(id);
  const editable = canWrite() && i.status !== "closed";
  const resolution = el("textarea", { maxlength: 4000, "aria-label": "Resolution", placeholder: "Resolution (required to resolve)" }, i.resolution || "");
  openDrawer(`Incident ${i.id}`,
    el("strong", {}, i.title),
    facts([["Severity", badge(i.severity)], ["Status", badge(i.status)], ["Created", when(i.created_at)],
      ["Resolved", i.resolved_at ? when(i.resolved_at) : "-"], ["Resolution", i.resolution]]),
    editable && resolution,
    editable && el("div", { class: "bar" }, NEXT_INCIDENT[i.status].map((s) => el("button", { onclick: guard(async () => {
      const body = { status: s };
      if (resolution.value.trim()) body.resolution = resolution.value;
      await api(`/incidents/${id}`, { method: "PATCH", body });
      await reload();
    }) }, `Mark ${s}`))),
    el("h3", {}, "Related alerts"),
    table(["#", "Title", "Status"], i.alerts.map((a) => ({ item: a, cells: [a.id, a.title, badge(a.status)] })), guard((a) => showAlert(a.id))),
    el("h3", {}, "Evidence references"), el("pre", {}, i.evidence_references.join("\n") || "None."),
    editable && noteForm(`/incidents/${id}/evidence`, reload, "Add evidence reference", "reference"),
    el("h3", {}, "Notes"),
    i.notes.length ? i.notes.map((n) => el("pre", {}, `${when(n.created_at)}  ${n.author}\n${n.body}`)) : el("pre", {}, "No notes."),
    editable && noteForm(`/incidents/${id}/notes`, reload));
}

export async function endpoints(refresh) {
  const rows = await api("/agents");
  const toggle = (a) => el("button", { onclick: guard(async () => {
    const remove = a.status !== "removed";
    if (remove && !confirm(`Remove ${a.hostname}? Its API key stops working.`)) return;
    await api(`/agents/${a.id}`, { method: "PATCH", body: { is_active: !remove } });
    await refresh();
  }) }, a.status === "removed" ? "Restore" : "Remove");
  return [table(["Hostname", "System", "IP address", "Version", "Last heartbeat", "Status", "Events (24 h)", ""],
    rows.map((a) => ({ item: a, cells: [a.hostname, a.operating_system, a.ip_address || "-", a.agent_version,
      when(a.last_heartbeat_at), badge(a.status), a.events_24h, isAdmin() ? toggle(a) : ""] })))];
}

function sample(rule) {
  const event = { event_type: "", username: "sample", source_ip: "192.0.2.10", normalized_data: {} };
  const apply = (target, conditions) => {
    for (const [name, value] of Object.entries(conditions || {})) {
      if (value && value.regex) continue;
      const wanted = Array.isArray(value) ? value[0] : value;
      if (name.startsWith("normalized_data.")) target.normalized_data[name.split(".")[1]] = wanted;
      else target[name] = wanted;
    }
    return target;
  };
  const main = apply(structuredClone(event), rule.match);
  if (!main.event_type) main.event_type = "system_log";
  const count = rule.type === "sequence" ? rule.threshold : rule.threshold - 1;
  const earlier = rule.type === "sequence" ? apply(structuredClone(event), rule.preceded_by) : main;
  const list = Array.from({ length: Math.min(count, 199) }, (_, i) => {
    const item = structuredClone(earlier);
    item.offset_seconds = 0;
    if (rule.distinct) item.normalized_data[rule.distinct.split(".")[1]] = i + 1;
    return item;
  });
  const last = structuredClone(main);
  last.offset_seconds = 1;
  if (rule.distinct) last.normalized_data[rule.distinct.split(".")[1]] = count + 1;
  if (rule.match.raw_message?.regex) last.raw_message = "type a sample message here";
  return { events: [...list, last] };
}

async function showRule(rule, refresh) {
  const definition = await api(`/rules/${rule.rule_id}/definition`);
  const threshold = el("input", { type: "number", min: 1, max: 100000, value: definition.threshold, "aria-label": "Threshold" });
  const input = el("textarea", { rows: 14, "aria-label": "Sample events" }, JSON.stringify(sample(definition), null, 1));
  const result = el("strong", {});
  const update = (body) => guard(async () => {
    await api(`/rules/${rule.rule_id}`, { method: "PATCH", body: body() });
    closeDrawer();
    await refresh();
  });
  openDrawer(`${rule.rule_id} ${rule.name}`,
    el("p", {}, rule.description),
    isAdmin() && el("div", { class: "bar" },
      el("button", { onclick: update(() => ({ enabled: !rule.enabled })) }, rule.enabled ? "Disable rule" : "Enable rule"),
      threshold, el("button", { onclick: update(() => ({ threshold: Number(threshold.value) })) }, "Save threshold")),
    el("h3", {}, "Definition"), el("pre", {}, JSON.stringify(definition, null, 2)),
    canWrite() && definition.type !== "heartbeat" && [
      el("h3", {}, "Test with sample events (simulation, nothing is saved)"), input,
      el("button", { onclick: guard(async () => {
        const r = await api(`/rules/${rule.rule_id}/test`, { method: "POST", body: JSON.parse(input.value) });
        result.textContent = r.fired ? `Would alert (${r.matched_events} events matched)` : "Would not alert";
      }) }, "Run test"), result]);
}

export async function rules(refresh) {
  const rows = await api("/rules");
  return [table(["Rule", "Name", "Severity", "State", "Description"],
    rows.map((r) => ({ item: r, cells: [r.rule_id, r.name, badge(r.severity), r.enabled ? "Enabled" : "Disabled", r.description] })),
    guard((r) => showRule(r, refresh)))];
}

let hours = 24;
export async function analytics(refresh) {
  const s = await api(`/stats?hours=${hours}`);
  const range = el("select", { "aria-label": "Period", onchange: () => { hours = Number(range.value); refresh(); } },
    [[24, "Last 24 hours"], [72, "Last 3 days"], [168, "Last 7 days"]].map(([v, t]) => el("option", { value: v }, t)));
  range.value = String(hours);
  const bars = (title, rows) => chart(title, "bar", rows.map((r) => r[0]), rows.map((r) => r[1]));
  return [el("div", { class: "bar" }, range),
    el("div", { class: "grid" },
      timeline("Event trend", s.event_timeline, s.hours), timeline("Alert trend", s.alert_timeline, s.hours),
      severityChart("Event severity", s.event_severity), severityChart("Alert severity", s.alert_severity),
      bars("Most frequent event types", s.event_types), bars("Events by endpoint", s.hosts)),
    panel("Detection rule performance", table(["Rule", "Name", "Alerts", "False positives"],
      s.rules.map((r) => ({ item: r, cells: [r.rule_id, r.name, r.alerts, r.false_positives] }))))];
}

export async function intel(refresh) {
  const data = await api("/intel/sources");
  const check = (ip) => el("button", { onclick: guard(async () => {
    const r = await api("/intel/lookup", { method: "POST", body: { ip } });
    openDrawer(`Reputation of ${r.ip}`, facts([["Abuse score (0-100)", r.score], ["Reports (90 days)", r.reports],
      ["Country", r.country], ["ISP", r.isp], ["Last reported", r.last_reported ? when(r.last_reported) : "never"]]),
      el("p", {}, "Source: AbuseIPDB community reports. A low score does not prove an address is safe."));
  }) }, "Check");
  return [
    el("p", {}, data.reputation_enabled
      ? "Reputation lookups are on. Only public addresses are sent to AbuseIPDB."
      : "Reputation lookups are off (no API key). The analysis below uses only your own events."),
    table(["Source IP", "Scope", "Failures", "Successes", "Firewall", "Hosts", "Alerts", "Last seen", ""],
      data.sources.map((s) => ({ item: s, cells: [s.ip, s.scope, s.failures, s.successes, s.firewall, s.hosts,
        s.alerts, when(s.last_seen),
        data.reputation_enabled && s.scope === "public" && canWrite() ? check(s.ip) : ""] }))),
  ];
}

const ROLES = ["viewer", "analyst", "admin"];

export async function settings(refresh) {
  const [users, system] = await Promise.all([api("/users"), api("/system")]);
  const save = (path, method, body) => guard(async () => {
    await api(path, { method, body: body() });
    await refresh();
  });
  const name = el("input", { placeholder: "Username", maxlength: 64, autocomplete: "off", "aria-label": "Username" });
  const password = el("input", { type: "password", placeholder: "Password (12+)", maxlength: 128, autocomplete: "new-password", "aria-label": "Password" });
  const role = el("select", { "aria-label": "Role" }, ROLES.map((r) => el("option", { value: r }, r)));
  const roleSelect = (u) => {
    const node = el("select", { "aria-label": `Role of ${u.username}` }, ROLES.map((r) => el("option", { value: r }, r)));
    node.value = u.role;
    node.addEventListener("change", save(`/users/${u.id}`, "PATCH", () => ({ role: node.value })));
    return node;
  };
  return [
    panel("Dashboard users", table(["Username", "Role", "State", ""], users.map((u) => ({ item: u, cells: [
      u.username, roleSelect(u), u.is_active ? "Active" : "Disabled",
      el("button", { onclick: save(`/users/${u.id}`, "PATCH", () => ({ is_active: !u.is_active })) },
        u.is_active ? "Disable" : "Enable")] }))),
      el("div", { class: "bar" }, name, password, role,
        el("button", { onclick: save("/users", "POST", () => ({ username: name.value, password: password.value, role: role.value })) }, "Add user"))),
    panel("Roles", facts([["viewer", "Read events, alerts, incidents and rules"],
      ["analyst", "Also work on alerts and incidents"], ["admin", "Also change rules, agents and users"]])),
    panel("System", facts(Object.entries(system).map(([k, v]) => [k.replaceAll("_", " "), String(v)]))),
    panel("Agents", el("p", {}, "Manage agents on the ", el("a", { href: "#endpoints" }, "Endpoints"), " page. New agents need an enrollment token from the server command line.")),
  ];
}
