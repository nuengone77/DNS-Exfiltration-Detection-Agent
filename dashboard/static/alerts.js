// The alert list: filters and pages.
import { api, serverNow } from "./api.js";
import { $, STATUS, UNKNOWN_PROCESS, element, severityBadge, showScoring } from "./dom.js";
import { cleanDomain, listAddress, since } from "./filters.js";
import { defang, shorten, utcTime, visible } from "./text.js";

const PAGE = 50;
let filters = null; // what the table shows now
let query = null;
let cursor = null;
let turn = 0; // answers to an older question are ignored

function row(alert) {
  const open = element("a", utcTime(alert.created_utc));
  open.href = `#/alerts/${alert.alert_id}`;
  open.setAttribute("aria-label", `ดูแจ้งเตือน ${alert.alert_id} เวลา ${utcTime(alert.created_utc)}`);
  const name = alert.kind === "window"
    ? element("td", `รวม ${alert.window.volume} ตัวอักษร ใน ${alert.window.window_s / 60} นาที`)
    : element("td", shorten(defang(alert.qname)), "name");
  if (alert.kind === "query") name.title = defang(alert.qname);
  const process = alert.kind === "window" ? alert.window.processes.join(", ") : alert.source_process?.name;
  const line = element("tr", [
    element("td", open, "time"),
    element("td", severityBadge(alert.severity)),
    element("td", visible(alert.agent_id)),
    element("td", shorten(defang(alert.registered_domain)), "name"),
    name,
    element("td", alert.p_exfil === null ? "–" : alert.p_exfil.toFixed(2), "number"),
    element("td", process ? shorten(visible(process), 32) : UNKNOWN_PROCESS),
    element("td", STATUS[alert.status]),
  ]);
  line.id = `row-${alert.alert_id}`;
  return line;
}

function showForm(agents) {
  const names = agents.map((a) => a.agent_id);
  if (filters.agent_id && !names.includes(filters.agent_id)) names.push(filters.agent_id);
  const all = element("option", "ทั้งหมด");
  all.value = "";
  $("filter-agent_id").replaceChildren(all, ...names.map((name) => {
    const option = element("option", visible(name));
    option.value = name;
    return option;
  }));
  for (const [name, value] of Object.entries(filters)) $(`filter-${name}`).value = value;
  $("clear").hidden = listAddress(filters) === "#/alerts";
}

function showMore() {
  const shown = $("rows").children.length;
  $("table").hidden = shown === 0;
  $("empty").hidden = shown > 0;
  $("empty").textContent = listAddress(filters) === "#/alerts"
    ? "ไม่มีแจ้งเตือนใน 24 ชั่วโมงล่าสุด" : "ไม่มีแจ้งเตือนที่ตรงกับตัวกรอง";
  $("more").hidden = cursor === null;
  $("shown").textContent = shown ? `แสดง ${shown} รายการ${cursor === null ? " ครบแล้ว" : ""}` : "";
}

export function isShowing(wanted) {
  return filters !== null && listAddress(filters) === listAddress(wanted);
}

export async function loadList(wanted) {
  const mine = ++turn;
  const { agents } = await api.agents(); // first, because it also tells the server's time
  const start = since(wanted.range, serverNow());
  const { range, ...exact } = wanted;
  const question = { ...exact, since: start, limit: PAGE };
  const [summary, page] = await Promise.all([
    api.summary(), api.alerts(question)]);
  if (mine !== turn) return false;
  filters = wanted;
  query = question;
  cursor = page.next_cursor;
  showScoring(summary.scoring_available); // the list may be incomplete
  showForm(agents);
  $("rows").replaceChildren(...page.alerts.map(row));
  showMore();
  return true;
}

export async function loadMore() {
  const mine = turn;
  const first = $("rows").children.length;
  const page = await api.alerts({ ...query, cursor });
  if (mine !== turn) return;
  cursor = page.next_cursor;
  $("rows").append(...page.alerts.map(row));
  showMore();
  $("rows").children[first]?.querySelector("a").focus();
}

/** After triage: change the row in place, so the analyst keeps their position in the list. */
export function updateRow(alert) {
  $(`row-${alert.alert_id}`)?.replaceWith(row(alert));
}

export function clearList() {
  turn += 1;
  filters = null;
  $("rows").replaceChildren();
}

export function readForm() {
  const wanted = {};
  for (const name of ["range", "severity", "status", "agent_id"]) wanted[name] = $(`filter-${name}`).value;
  return { ...wanted, registered_domain: cleanDomain($("filter-registered_domain").value) };
}
