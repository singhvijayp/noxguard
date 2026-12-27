// DOM helpers. Log data is attacker-controlled, so text is only ever set with
// textContent (through append); innerHTML is never used.
export function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(props)) {
    if (name.startsWith("on")) node.addEventListener(name.slice(2), value);
    else if (value !== undefined && value !== false) node.setAttribute(name, value === true ? "" : value);
  }
  node.append(...children.flat().filter((c) => c !== null && c !== undefined && c !== false));
  return node;
}

export const when = (value) => (value ? new Date(value).toLocaleString() : "never");
export const badge = (value) => el("span", { class: `badge ${value}` }, String(value).replace("_", " "));

export function table(headings, rows, onClick) {
  if (!rows.length) return el("p", {}, "Nothing to show yet.");
  return el("div", { class: "scroll" }, el("table", {},
    el("thead", {}, el("tr", {}, headings.map((h) => el("th", {}, h)))),
    el("tbody", {}, rows.map(({ cells, item }) => el("tr",
      onClick ? { class: "click", tabindex: 0, onclick: () => onClick(item),
        onkeydown: (e) => e.key === "Enter" && onClick(item) } : {},
      cells.map((c) => (c instanceof HTMLTableCellElement ? c : el("td", {}, c))))))));
}

export function select(label, options, value, onChange) {
  const node = el("select", { "aria-label": label, onchange: () => onChange(node.value) },
    el("option", { value: "" }, `All ${label}`),
    options.map((o) => el("option", { value: o }, o.replace("_", " "))));
  node.value = value;
  return node;
}

export const facts = (pairs) => el("dl", {}, pairs.flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v ?? "-")]));

export function showError(error) {
  document.getElementById("error").textContent = error ? error.message : "";
}

// Wraps an action so that a failure is shown instead of silently ignored.
export const guard = (action) => async (...args) => {
  try { showError(null); await action(...args); } catch (error) { showError(error); }
};

const drawer = () => document.getElementById("drawer");
export function closeDrawer() { drawer().hidden = true; drawer().replaceChildren(); }
export function openDrawer(title, ...content) {
  drawer().replaceChildren(el("div", { class: "bar" }, el("h2", {}, title),
    el("button", { onclick: closeDrawer }, "Close")), ...content.flat().filter(Boolean));
  drawer().hidden = false;
}
