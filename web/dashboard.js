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

const utcDates = new Intl.DateTimeFormat("en-GB", { timeZone: "UTC", weekday: "short", day: "numeric", month: "short" });
const regions = Intl.DisplayNames && new Intl.DisplayNames("en", { type: "region" });
const shares = new Intl.NumberFormat("en-US", { style: "percent", maximumFractionDigits: 1 });
const unsigned = n => Number.isSafeInteger(n) && n >= 0;
const daySeconds = 86400;
// Null follows the current UTC day, including across midnight.
let selectedDay = null;

function validDays(days, now) {
  if (!Array.isArray(days) || !days.length || days.length > 7) return false;
  const today = Math.floor(now / daySeconds) * daySeconds;
  return days.every((day, i) => {
    if (!day || day.day_start !== today - (days.length - 1 - i) * daySeconds) return false;
    const { connection_requests: total, estimated_accounts: estimate, requests_by_country: counts } = day;
    if (!unsigned(total) || !(estimate === null || (unsigned(estimate) && estimate <= total))) return false;
    if (!counts || typeof counts !== "object" || Array.isArray(counts)) return false;
    const entries = Object.entries(counts);
    return entries.every(([code, n]) => /^(?:[A-Z]{2}|unknown)$/.test(code) && unsigned(n) && n > 0)
      && entries.reduce((sum, [, n]) => sum + n, 0) === total;
  });
}

function meter(parent, fraction) {
  const track = node(parent, "span");
  track.className = "meter";
  track.setAttribute("aria-hidden", "true");
  node(track, "span").style.width = fraction * 100 + "%";
}

function showCountries(day) {
  const total = day.connection_requests;
  const text = numbers.format(total) + (total === 1 ? " request" : " requests")
    + " · " + utcDates.format(day.day_start * 1000) + " UTC";
  const summary = byId("countrySummary");
  if (summary.textContent !== text) summary.textContent = text;
  const list = byId("countries");
  list.replaceChildren();
  const entries = Object.entries(day.requests_by_country)
    .sort(([a, x], [b, y]) => y - x || a.localeCompare(b));
  for (const [code, n] of entries) {
    const row = node(list, "li");
    const label = code === "unknown" ? "Unknown" : regions?.of(code) || code;
    node(row, "span", label);
    meter(row, n / total);
    node(row, "strong", numbers.format(n));
    node(row, "small", n / total < .001 ? "<0.1%" : shares.format(n / total));
  }
  // Long country lists can be scrolled from the keyboard, too.
  if (list.scrollHeight > list.clientHeight) list.tabIndex = 0;
  else list.removeAttribute("tabindex");
  const hint = byId("countryHint");
  hint.hidden = total > 0 && !day.requests_by_country.unknown;
  hint.textContent = total ? "Unknown means no verified country was available." : "No internet connection requests for this day.";
}

function showUsage(value) {
  const days = value?.daily_usage;
  const list = byId("days");
  byId("usage").hidden = !value;
  byId("origins").hidden = !days;
  if (!days) {
    list.replaceChildren();
    byId("countries").replaceChildren();
    byId("countrySummary").textContent = "";
    byId("dailyDescription").textContent = "This coordinator isn’t reporting daily internet usage.";
    selectedDay = null;
    return;
  }
  byId("dailyDescription").textContent = "Estimated accounts that tried to connect over the internet.";
  const today = days[days.length - 1];
  const selected = days.find(day => day.day_start === selectedDay) || today;
  if (selected === today) selectedDay = null;
  const maximum = Math.max(1, ...days.map(day => day.estimated_accounts));
  // Keep the buttons in place on refresh so keyboard focus survives polling.
  while (list.children.length > days.length) list.lastChild.remove();
  days.slice().reverse().forEach((day, i) => {
    const button = list.children[i] || node(list, "button");
    const date = utcDates.format(day.day_start * 1000);
    const count = day.estimated_accounts;
    button.replaceChildren();
    node(button, "span", i ? date : "Today (UTC)");
    meter(button, count / maximum);
    node(button, "strong", count === null ? "—" : numbers.format(count));
    button.setAttribute("aria-pressed", String(day === selected));
    button.setAttribute("aria-controls", "origins");
    button.title = "Show requests by country for " + date + " UTC";
    button.setAttribute("aria-label", date + " UTC, " + (count === null ? "estimate unavailable" :
      numbers.format(count) + (count === 1 ? " estimated account" : " estimated accounts")) + ", show requests by country");
    button.onclick = () => {
      selectedDay = i ? day.day_start : null;
      showUsage(value);
    };
  });
  showCountries(selected);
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
  showUsage(value);
  if (value) return chart();
  byId("plot").hidden = true;
  byId("message").hidden = false;
  byId("summary").textContent = "Statistics from this coordinator";
  byId("messageTitle").textContent = state === "loading" ? "Loading statistics…" : "Couldn’t reach the coordinator";
  byId("hint").textContent = state === "loading" ? "" : "Check that the service is running and try again.";
}

function valid(value) {
  const series = (items, length) => Array.isArray(items) && items.length === length && items.every(unsigned);
  return value && ["active_registrations", "active_pairs", "rejected_packets", "uptime_seconds", "as_of"]
    .every(key => unsigned(value[key]))
    && series(value.matches_last_day, 24) && series(value.matches_last_hour, 60)
    && value.as_of <= 8640000000000
    && (value.daily_usage === undefined || validDays(value.daily_usage, value.as_of));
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
