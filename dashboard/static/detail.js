// One alert: what was asked, why it was flagged, by which program, and the triage form.
import { api } from "./api.js";
import { $, STATUS, UNKNOWN_PROCESS, describe, element, facts, severityBadge } from "./dom.js";
import { defang, utcTime, visible, visibleLines } from "./text.js";

const FEATURE = {
  sub_len: "ความยาวส่วนหน้าโดเมน (ตัวอักษร)",
  sub_num_labels: "จำนวนส่วนที่คั่นด้วยจุด",
  max_label_len: "ความยาวของส่วนที่ยาวที่สุด",
  mean_label_len: "ความยาวเฉลี่ยของแต่ละส่วน",
  sub_entropy: "ความสุ่มของตัวอักษร (entropy)",
  digit_ratio: "สัดส่วนตัวเลข",
  alpha_ratio: "สัดส่วนตัวอักษร a–z",
  other_ratio: "สัดส่วนอักขระอื่น เช่น - _",
  hex_ratio: "สัดส่วนอักขระแบบเลขฐานสิบหก",
  vowel_ratio: "สัดส่วนสระในตัวอักษร",
  longest_digit_run: "ตัวเลขติดกันยาวที่สุด",
  longest_consonant_run: "พยัญชนะติดกันยาวที่สุด",
  unique_char_ratio: "สัดส่วนอักขระที่ไม่ซ้ำ",
  charset_hex: "ใช้เฉพาะอักขระฐานสิบหก (1 = ใช่)",
  charset_base32: "ใช้เฉพาะอักขระ base32 (1 = ใช่)",
  charset_b64url: "ใช้เฉพาะอักขระ base64url (1 = ใช่)",
};
const MEANING = {
  HIGH: "โมเดลให้คะแนนชื่อนี้ถึงเกณฑ์สูง คล้ายชื่อที่ใช้ส่งข้อมูลออกทาง DNS",
  MEDIUM: "โมเดลให้คะแนนชื่อนี้ถึงเกณฑ์ปานกลาง ชื่อสุ่มของบริการปกติก็อาจถึงเกณฑ์นี้ได้",
  INFO: "ชื่อนี้ถึงเกณฑ์ แต่โดเมนอยู่ในรายชื่อที่เชื่อถือ จึงเก็บไว้เป็นข้อมูลเท่านั้น",
};

let current = null;
let turn = 0;
// Notes typed but not saved, by alert. In memory only, so they survive a lost session but not a reload.
const drafts = new Map();

function typed() {
  const chosen = [...document.getElementsByName("status")].find((choice) => choice.checked);
  return { status: chosen.value, note: $("note").value.trim() || null };
}

export function hasUnsaved() {
  if (!current) return drafts.size > 0;
  const { status, note } = typed();
  return status !== current.status || note !== current.triage.note || [...drafts.keys()].some((id) => id !== current.alert_id);
}

function keepDraft() {
  if (!current) return;
  const now = typed();
  if (now.status !== current.status || now.note !== current.triage.note) drafts.set(current.alert_id, now);
  else drafts.delete(current.alert_id);
}

function fill({ status, note }) {
  for (const choice of document.getElementsByName("status")) choice.checked = choice.value === status;
  $("note").value = note ?? "";
}

export function dropDrafts() {
  drafts.clear();
}

export function draftCount() {
  return drafts.size;
}

function box(title, ...content) {
  return element("section", [element("h3", title), ...content], "box");
}

function why(alert) {
  if (alert.kind === "query") return MEANING[alert.severity];
  const w = alert.window;
  const text = `เครื่องนี้ถามชื่อที่ไม่ซ้ำกันใต้โดเมนนี้รวม ${w.volume}${w.truncated ? "+" : ""} ตัวอักษร ภายใน ${w.window_s / 60} นาที`
    + ` และมี ${w.flagged} ชื่อที่โมเดลมองว่าน่าสงสัย`;
  if (alert.allowlisted) return `${text} โดเมนอยู่ในรายชื่อที่เชื่อถือ จึงเก็บไว้เป็นข้อมูลเท่านั้น`;
  return w.level === "HIGH" && alert.severity !== "HIGH"
    ? `${text} ตามกฎเข้าเกณฑ์สูง แต่แสดงเป็นปานกลางจนกว่ากฎนี้จะผ่านการทดสอบใน lab` : text;
}

function queryBox(alert, event) {
  return box("ชื่อที่ถาม",
    element("p", defang(alert.qname), "name long"),
    facts([
      ["โดเมนที่จดทะเบียน", defang(alert.registered_domain), "name"],
      ["คะแนนจากโมเดล (0–1)", alert.p_exfil.toFixed(3)],
      ["เวลาที่ถาม (UTC)", event ? utcTime(event.ts_utc) : "ไม่มีข้อมูล"],
      ["ชนิดคำถาม", visible(event?.dns.qtype ?? "ไม่ทราบ")],
    ]));
}

function windowBox(alert) {
  const w = alert.window;
  return box("พฤติกรรมในช่วงเวลา",
    facts([
      ["โดเมนที่จดทะเบียน", defang(alert.registered_domain), "name"],
      ["ช่วงเวลาเริ่ม (UTC)", utcTime(w.start_utc)],
      ["ความยาวช่วง", `${w.window_s / 60} นาที`],
      ["ปริมาณรวม", `${w.volume}${w.truncated ? "+" : ""} ตัวอักษร`],
      ["ชื่อที่น่าสงสัย", `${w.flagged}${w.truncated ? "+" : ""} ชื่อ`],
    ]),
    element("h4", "ตัวอย่างชื่อ"),
    element("ul", w.example_qnames.map((name) => element("li", defang(name), "name long"))));
}

function featureBox(alert) {
  const rows = alert.top_features.map((f) => element("tr", [
    element("td", FEATURE[f.name] ?? visible(f.name)),
    element("td", Number.isInteger(f.value) ? String(f.value) : f.value.toFixed(3), "number")]));
  return box("ค่าของชื่อนี้ใน 5 ตัววัดที่โมเดลใช้มากที่สุด",
    element("div", element("table", element("tbody", rows)), "scroll"),
    element("p", "เรียงตามความสำคัญของตัววัดต่อโมเดลโดยรวม ไม่ใช่เหตุผลเฉพาะของชื่อนี้", "quiet"));
}

function processBox(alert) {
  const note = element("p", "แสดงผลเท่านั้น ไม่ได้ใช้ตัดสิน", "quiet");
  if (alert.kind === "window") {
    const names = alert.window.processes;
    return box("โปรเซสต้นทาง", note, names.length
      ? element("ul", names.map((name) => element("li", visible(name), "long"))) : element("p", UNKNOWN_PROCESS));
  }
  const p = alert.source_process;
  if (!p) return box("โปรเซสต้นทาง", note, element("p", UNKNOWN_PROCESS));
  return box("โปรเซสต้นทาง", note, facts([
    ["ชื่อ", visible(p.name), "long"], ["พาธ", visible(p.image_path), "name long"], ["PID", p.pid],
    ["GUID", visible(p.guid ?? "ไม่มี"), "name long"],
    ["ป้ายกำกับ", p.tags.length ? p.tags.map(visible).join(", ") : "ไม่มี"]]));
}

function scoringBox({ scoring }) {
  return box("ระบบตัดสินอย่างไร", facts([
    ["วิธี", { rf: "โมเดลต่อชื่อ (Random Forest)", window_rule: "กฎช่วงเวลา ใช้คะแนนจากโมเดล" }[scoring.scorer] ?? visible(scoring.scorer)],
    ["โมเดล", visible(scoring.model_id), "name long"], ["SHA-256 ของโมเดล", visible(scoring.model_sha256), "name long"],
    ["เวอร์ชันของตัววัด", visible(scoring.feature_spec_version)],
    ["SHA-256 ของค่าตั้ง", visible(scoring.detection_config_sha256), "name long"],
    ["เวอร์ชันโปรแกรมตรวจจับ", visible(scoring.engine_version)]]));
}

function relatedBox(ids) {
  if (!ids.length) return box("แจ้งเตือนอื่นในเหตุการณ์เดียวกัน", element("p", "ไม่มี"));
  const links = ids.map((id) => {
    const link = element("a", id);
    link.href = `#/alerts/${id}`;
    return element("li", link);
  });
  const more = ids.length >= 100 ? [element("p", "แสดง 100 รายการล่าสุด", "quiet")] : [];
  return box("แจ้งเตือนอื่นในเหตุการณ์เดียวกัน", element("ul", links, "ids"), ...more);
}

function showTriage(alert) {
  const { by, at, note } = alert.triage;
  $("detail-status").textContent = STATUS[alert.status];
  $("triage-last").textContent = by ? `แก้ล่าสุดโดย ${visible(by)} เมื่อ ${utcTime(at)} UTC` : "ยังไม่มีใครตรวจ";
  $("triage-shown").hidden = note === null;
  $("triage-shown").textContent = note === null ? "" : visibleLines(note);
  fill({ status: alert.status, note });
}

export async function loadDetail(id) {
  const mine = ++turn;
  keepDraft();
  current = null;
  const { alert, event, related_alert_ids: related } = await api.alert(id);
  if (mine !== turn) return;
  current = alert;
  $("detail-title").textContent = `แจ้งเตือน ${alert.alert_id}`;
  $("detail-severity").replaceChildren(severityBadge(alert.severity));
  $("detail-facts").replaceChildren(facts([
    ["แจ้งเมื่อ (UTC)", utcTime(alert.created_utc)], ["agent", visible(alert.agent_id)],
    ["รายชื่อที่เชื่อถือ", alert.allowlisted ? "อยู่ในรายชื่อ" : "ไม่อยู่"]]));
  $("detail-why").textContent = why(alert);
  $("detail-boxes").replaceChildren(
    ...(alert.kind === "query" ? [queryBox(alert, event), featureBox(alert)] : [windowBox(alert)]),
    processBox(alert), scoringBox(alert), relatedBox(related));
  $("triage-result").textContent = "";
  showTriage(alert);
  const draft = drafts.get(id);
  if (!draft) return;
  fill(draft);
  $("triage-result").textContent = "นำสิ่งที่กรอกค้างไว้กลับมาแล้ว ยังไม่ได้บันทึก";
}

export function clearDetail() {
  turn += 1;
  keepDraft();
  current = null;
  for (const part of ["title", "severity", "status", "why", "facts", "boxes"]) $(`detail-${part}`).replaceChildren();
  for (const part of ["last", "shown", "result"]) $(`triage-${part}`).replaceChildren();
  $("note").value = "";
}

/** Returns the changed alert. Throws if it was not saved; the typed note then stays in the form. */
export async function saveTriage() {
  const alert = current;
  if (!alert) return null; // another alert is being opened
  $("triage-result").textContent = "กำลังบันทึก…";
  const changed = await api.triage(alert.alert_id, typed());
  drafts.delete(alert.alert_id);
  if (current === alert) {
    current = changed;
    showTriage(changed);
    $("triage-result").textContent = "บันทึกแล้ว";
  }
  return changed;
}

export function triageFailed(error) {
  $("triage-result").textContent = error.status === 0 // no answer, so it may have arrived
    ? `ไม่แน่ใจว่าบันทึกแล้วหรือไม่ กดบันทึกอีกครั้งได้: ${describe(error)}` : `ยังไม่ได้บันทึก: ${describe(error)}`;
}
