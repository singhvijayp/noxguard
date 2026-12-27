import { api, session } from "/js/api.js";
import { closeDrawer, showError } from "/js/ui.js";
import * as views from "/js/views.js";

const PAGES = {
  overview: "Overview", events: "Live events", alerts: "Alerts", incidents: "Incidents",
  endpoints: "Endpoints", rules: "Detection rules", analytics: "Analytics",
  intel: "Threat intel", settings: "Settings",
};
const AUTO_REFRESH = new Set(["overview", "events", "alerts", "incidents", "endpoints"]);
const byId = (id) => document.getElementById(id);
const current = () => (PAGES[location.hash.slice(1)] ? location.hash.slice(1) : "overview");
let rendering = 0;

async function render() {
  const page = current();
  const turn = ++rendering;
  byId("title").textContent = PAGES[page];
  document.querySelectorAll("nav a").forEach((a) =>
    a.toggleAttribute("aria-current", a.hash === `#${page}`));
  try {
    const content = await views[page](render);
    if (turn !== rendering) return; // the user moved on while we were loading
    views.destroyCharts();
    byId("view").replaceChildren(...content.filter(Boolean));
    views.drawCharts(byId("view"));
    showError(null);
  } catch (error) {
    showError(error);
  }
}

// Do not redraw a page while someone is typing or choosing in it.
const busy = () => ["INPUT", "SELECT", "TEXTAREA"].includes(document.activeElement?.tagName);

function connect() {
  const socket = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/api/v1/ws`);
  const live = byId("live");
  let first = true;
  socket.onopen = () => { socket.send(session.token); live.textContent = "live"; live.className = "badge online"; };
  socket.onmessage = () => {
    const page = current();
    if (!first && AUTO_REFRESH.has(page) && !busy() && !(page === "events" && views.eventsPaused())) render();
    first = false;
  };
  socket.onclose = (event) => {
    live.textContent = "offline";
    live.className = "badge disconnected";
    if (event.code === 4401) { session.end(); location.reload(); } else setTimeout(connect, 5000);
  };
}

function start() {
  byId("login").hidden = true;
  byId("shell").hidden = false;
  byId("who").textContent = session.role;
  byId("settings-link").hidden = session.role !== "admin";
  addEventListener("hashchange", () => { closeDrawer(); render(); });
  // Connection status of endpoints changes with time, not only with new data.
  setInterval(() => { if (["overview", "endpoints"].includes(current()) && !busy()) render(); }, 30_000);
  render();
  connect();
}

byId("logout").addEventListener("click", () => { session.end(); location.reload(); });
byId("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = new FormData(event.target);
  try {
    const result = await api("/auth/login", { method: "POST",
      body: { username: form.get("username"), password: form.get("password") } });
    session.start(result.access_token, result.role);
    event.target.reset();
    start();
  } catch (error) {
    byId("login-error").textContent = error.message;
  }
});

if (session.token) start(); else byId("login").hidden = false;
