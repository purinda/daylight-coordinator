"use strict";

const byId = id => document.getElementById(id);
const main = document.querySelector("main");
const ranges = document.querySelectorAll(".range button");
const numbers = new Intl.NumberFormat("en-US");
const times = new Intl.DateTimeFormat("en-GB", { hour: "2-digit", minute: "2-digit" });
const count = value => numbers.format(value) + (value === 1 ? " match" : " matches");
const time = seconds => times.format(seconds * 1000);
let period = "day";
let stats = null;
let timer;
let pending = false;

function uptime(seconds) {
  if (seconds < 60) return seconds + "s";
  const d = Math.floor(seconds / 86400);
  const h = Math.floor(seconds / 3600) % 24;
  const m = Math.floor(seconds / 60) % 60;
  return (d ? d + "d " : "") + (h || d ? h + "h " : "") + m + "m";
}

function node(parent, tag, text) {
  const el = document.createElement(tag);
  if (text != null) el.textContent = text;
  parent.append(el);
  return el;
}

function chart() {
  for (const button of ranges) {
    button.setAttribute("aria-pressed", String(period === button.dataset.range));
  }
  if (!stats) return;
  const hourly = period === "day";
  const values = hourly ? stats.matches_last_day : stats.matches_last_hour;
  const seconds = hourly ? 3600 : 60;
  const total = values.reduce((a, b) => a + b, 0);
  const summary = count(total) + " · " + (hourly ? "Hourly" : "Minute") + " totals in local time";
  if (byId("summary").textContent !== summary) byId("summary").textContent = summary;
  byId("plot").hidden = !total;
  byId("message").hidden = !!total;
  if (!total) {
    byId("messageTitle").textContent = "No matches in this period";
    byId("hint").textContent = "Activity will appear here when devices find each other.";
    return;
  }

  const bars = byId("bars"), grid = byId("grid"), ticks = byId("ticks"), tip = byId("tip");
  [bars, grid, ticks].forEach(el => el.replaceChildren());
  tip.hidden = true;
  const peak = Math.max(...values);
  const divisor = 10 ** Math.floor(Math.log10(Math.max(peak / 4, 1)));
  const step = [1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10]
    .map(k => k * divisor).find(n => Number.isInteger(n) && n * 4 >= peak);
  for (let i = 0; i <= 4; ++i) {
    const line = node(grid, "div");
    line.style.bottom = 25 * i + "%";
    node(line, "span", numbers.format(step * i));
  }

  // The newest bucket is still in progress. Align the labels to the server
  // timestamp, then display them using the browser's local time zone.
  const start = Math.floor(stats.as_of / seconds) * seconds - (values.length - 1) * seconds;
  values.forEach((value, i) => {
    const label = time(start + i * seconds);
    const message = label + " · " + count(value);
    const bar = node(bars, "div");
    const fraction = value / (4 * step);
    bar.setAttribute("role", "listitem");
    bar.setAttribute("aria-label", message);
    node(bar, "span").style.height = fraction * 100 + "%";
    bar.onpointerenter = () => {
      tip.hidden = false;
      tip.textContent = message;
      const left = bar.offsetLeft + (bar.offsetWidth - tip.offsetWidth) / 2;
      tip.style.left = Math.max(0, Math.min(bars.clientWidth - tip.offsetWidth, left)) + "px";
      tip.style.top = Math.max(-12, bars.clientHeight * (1 - fraction) - tip.offsetHeight - 6) + "px";
    };
    bar.onpointerleave = () => { tip.hidden = true; };
    if (i % (hourly ? 4 : 10) === 0 || i === values.length - 1) {
      const tick = node(ticks, "span", label);
      tick.style.left = 100 * (i + .5) / values.length + "%";
    }
  });
}

function render(value, state) {
  stats = value;
  main.dataset.state = state;
  const status = value ? "Online" : state === "loading" ? "Checking" : "Unavailable";
  document.querySelector(".dot").dataset.status = status;
  if (byId("status").textContent !== status) byId("status").textContent = status;
  byId("updated").textContent = value ? "Updated at " + time(value.as_of) : "";
  byId("registrations").textContent = value ? numbers.format(value.active_registrations) : "—";
  byId("pairs").textContent = value ? numbers.format(value.active_pairs) : "—";
  byId("rejected").textContent = value ? numbers.format(value.rejected_packets) : "—";
  byId("uptime").textContent = value ? uptime(value.uptime_seconds) : "—";
  byId("retry").hidden = state !== "error";
  ranges.forEach(button => { button.disabled = !value; });
  if (value) return chart();
  byId("plot").hidden = true;
  byId("message").hidden = false;
  byId("summary").textContent = "Statistics from this coordinator";
  byId("messageTitle").textContent = state === "loading" ? "Loading statistics…" : "Couldn’t reach the coordinator";
  byId("hint").textContent = state === "loading" ? "" : "Check that the service is running and try again.";
}

function valid(value) {
  const unsigned = n => Number.isSafeInteger(n) && n >= 0;
  const series = (items, length) => Array.isArray(items) && items.length === length && items.every(unsigned);
  return value && ["active_registrations", "active_pairs", "rejected_packets", "uptime_seconds", "as_of"]
    .every(key => unsigned(value[key]))
    && series(value.matches_last_day, 24) && series(value.matches_last_hour, 60);
}

// The browser handles the HTTP authentication challenge. The page never
// receives or stores the owner's password. Keep at most one request active.
async function refresh() {
  if (pending) return;
  clearTimeout(timer);
  pending = true;
  byId("refresh").disabled = true;
  if (!stats) render(null, "loading");
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 4500);
  try {
    const response = await fetch("/api/stats", {
      credentials: "same-origin", cache: "no-store", redirect: "error", signal: controller.signal
    });
    if (!response.ok) throw new Error();
    const value = await response.json();
    if (!valid(value)) throw new Error();
    render(value, "ready");
  } catch {
    render(null, "error");
  } finally {
    clearTimeout(timeout);
    pending = false;
    byId("refresh").disabled = false;
    if (stats && !document.hidden) timer = setTimeout(refresh, 5000);
  }
}

for (const button of ranges) {
  button.onclick = () => { period = button.dataset.range; chart(); };
}
byId("refresh").onclick = byId("retry").onclick = refresh;
document.addEventListener("visibilitychange", () => {
  if (document.hidden) clearTimeout(timer);
  else if (stats) refresh();
});
refresh();
