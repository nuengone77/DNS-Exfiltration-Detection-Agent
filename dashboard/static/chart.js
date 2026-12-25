// The alerts-over-time chart: stacked columns drawn as SVG. The arithmetic comes first and
// uses no page, so tests can run it alone.
import { $, SEVERITY, element } from "./dom.js";

const LEVELS = Object.keys(SEVERITY); // HIGH stands on the baseline, where heights compare best
const MOST_COLUMNS = 48;
const HOUR = 3600;
const DAY = 24 * HOUR;
const TICKS = [600, 1800, HOUR, 3 * HOUR, 6 * HOUR, 12 * HOUR, DAY, 2 * DAY, 7 * DAY];

/** Joins the server's buckets into at most 48 columns: [{start, seconds, HIGH, MEDIUM, INFO, total}]. */
export function toColumns(buckets) {
  const starts = buckets.map((b) => Date.parse(b.start_utc) / 1000);
  const size = starts.length > 1 ? starts[1] - starts[0] : HOUR;
  let seconds = size;
  while (buckets.length * size > MOST_COLUMNS * seconds) seconds *= 2;
  const columns = new Map();
  buckets.forEach((bucket, i) => {
    const start = Math.floor(starts[i] / seconds) * seconds;
    if (!columns.has(start)) columns.set(start, { start, seconds, HIGH: 0, MEDIUM: 0, INFO: 0, total: 0 });
    const column = columns.get(start);
    for (const level of LEVELS) {
      column[level] += bucket[level];
      column.total += bucket[level];
    }
  });
  return [...columns.values()];
}

/** Round axis values from 0 to at least `most`, in at most 4 steps. */
export function axisValues(most) {
  let step = 1;
  while (most > step * 4) step *= String(step).startsWith("2") ? 2.5 : 2; // 1, 2, 5, 10, 20, 50, ...
  const values = [0];
  while (values.at(-1) < most || values.length < 2) values.push(values.at(-1) + step);
  return values;
}

/** Times to label, at round hours or days (UTC), with room for each label. */
export function timeTicks(from, to, room) {
  const step = TICKS.find((s) => (to - from) / s <= room) ?? 7 * DAY;
  const ticks = [];
  for (let at = Math.ceil(from / step) * step; at < to; at += step) ticks.push(at);
  return ticks;
}

function iso(seconds) {
  return new Date(seconds * 1000).toISOString();
}

export function tickLabel(at) {
  return at % DAY === 0 ? iso(at).slice(5, 10) : iso(at).slice(11, 16);
}

export function period(column) {
  const from = iso(column.start);
  const to = iso(column.start + column.seconds);
  const day = `${from.slice(0, 10)}`;
  return column.seconds >= DAY ? day : `${day} ${from.slice(11, 16)}–${to.slice(11, 16)}`;
}

const PLOT = { height: 220, top: 10, bottom: 26, left: 44, right: 8 };
let columns = [];
let picked = -1;

function svg(tag, attributes, text) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  if (text !== undefined) node.textContent = text;
  return node;
}

/** A column part; only the top one of a stack has round corners. */
function part(x, y, width, height, round) {
  const r = round ? Math.min(4, width / 2, height) : 0;
  return `M${x} ${y + height}V${y + r}Q${x} ${y} ${x + r} ${y}H${x + width - r}Q${x + width} ${y} ${x + width} ${y + r}V${y + height}Z`;
}

function geometry() {
  const width = Math.max($("chart").clientWidth, 240);
  return { width, slot: (width - PLOT.left - PLOT.right) / columns.length };
}

function draw() {
  if (!columns.length || !$("chart").clientWidth) return;
  const { width, slot } = geometry();
  const values = axisValues(Math.max(...columns.map((c) => c.total)));
  const base = PLOT.height - PLOT.bottom;
  const scale = (base - PLOT.top) / values.at(-1);
  const nodes = [];
  for (const value of values) {
    const y = Math.round(base - value * scale) + 0.5;
    nodes.push(svg("line", { x1: PLOT.left, x2: width - PLOT.right, y1: y, y2: y, class: value ? "grid" : "axis" }));
    nodes.push(svg("text", { x: PLOT.left - 8, y: y + 4, "text-anchor": "end" }, value.toLocaleString("en")));
  }
  const from = columns[0].start;
  const to = columns.at(-1).start + columns.at(-1).seconds;
  const perSecond = (width - PLOT.left - PLOT.right) / (to - from);
  for (const at of timeTicks(from, to, Math.floor(width / 70))) {
    const x = PLOT.left + (at - from) * perSecond;
    nodes.push(svg("text", { x: Math.min(Math.max(x, PLOT.left + 14), width - 20), y: PLOT.height - 6, "text-anchor": "middle" }, tickLabel(at)));
  }
  const thick = Math.max(Math.min(slot - 2, 24), 1);
  columns.forEach((column, i) => {
    const x = PLOT.left + i * slot + (slot - thick) / 2;
    const present = LEVELS.filter((level) => column[level]);
    let y = base;
    for (const level of present) {
      const height = Math.max(column[level] * scale, 3); // one HIGH must stay visible beside many others
      const gap = level === present[0] ? 0 : 2;
      y = Math.max(y - height, 0);
      nodes.push(svg("path", { d: part(x, y, thick, Math.max(height - gap, 1), level === present.at(-1)), class: `mark ${level.toLowerCase()}` }));
    }
  });
  nodes.push(svg("rect", { id: "chart-pick", x: 0, y: PLOT.top, width: slot, height: base - PLOT.top, class: "pick", visibility: "hidden" }));
  $("chart").replaceChildren(...nodes);
  $("chart").setAttribute("viewBox", `0 0 ${width} ${PLOT.height}`);
  pick(-1);
}

function pick(index) {
  picked = index;
  const tip = $("chart-tip");
  tip.hidden = index < 0;
  const mark = $("chart").querySelector("#chart-pick");
  mark?.setAttribute("visibility", index < 0 ? "hidden" : "visible");
  if (index < 0) return;
  const column = columns[index];
  const { width, slot } = geometry();
  mark.setAttribute("x", PLOT.left + index * slot);
  tip.replaceChildren(element("strong", `${period(column)} UTC`),
    ...LEVELS.map((level) => element("span", [key(level), ` ${SEVERITY[level][1]} ${column[level].toLocaleString("en")}`])));
  // Beside the column, so it does not cover the one it describes.
  const right = PLOT.left + (index + 1) * slot + 6;
  const left = right + tip.offsetWidth <= width ? right : PLOT.left + index * slot - 6 - tip.offsetWidth;
  tip.style.left = `${Math.max(0, left)}px`;
}

/** The colour and the icon of a level, as in the table. */
function key(level) {
  const swatch = element("span", undefined, `swatch ${level.toLowerCase()}`);
  swatch.setAttribute("aria-hidden", "true");
  return swatch;
}

export function showChart(buckets) {
  columns = toColumns(buckets);
  const total = columns.reduce((sum, c) => sum + c.total, 0);
  $("chart-box").hidden = total === 0;
  $("chart-empty").hidden = total > 0;
  $("chart-legend").replaceChildren(...LEVELS.map((level) =>
    element("li", [key(level), ` ${SEVERITY[level].join(" ")}`])));
  $("chart-rows").replaceChildren(...columns.filter((c) => c.total).reverse().map((c) => element("tr", [
    element("td", period(c), "time"), ...LEVELS.map((level) => element("td", c[level].toLocaleString("en"), "number"))])));
  draw();
}

export function clearChart() {
  columns = [];
  for (const id of ["chart", "chart-rows", "chart-tip"]) $(id).replaceChildren();
}

export function startChart() {
  new ResizeObserver(draw).observe($("chart"));
  $("chart").addEventListener("pointermove", (event) => {
    const { slot } = geometry();
    const index = Math.floor((event.clientX - $("chart").getBoundingClientRect().left - PLOT.left) / slot);
    pick(index >= 0 && index < columns.length ? index : -1);
  });
  $("chart").addEventListener("pointerleave", () => pick(-1));
  $("chart").addEventListener("blur", () => pick(-1));
  $("chart").addEventListener("keydown", (event) => {
    const move = { ArrowLeft: -1, ArrowRight: 1 }[event.key];
    if (event.key === "Escape") pick(-1);
    if (!move || !columns.length) return;
    event.preventDefault();
    const start = picked < 0 ? (move > 0 ? -1 : columns.length) : picked;
    pick(Math.min(Math.max(start + move, 0), columns.length - 1));
  });
}
