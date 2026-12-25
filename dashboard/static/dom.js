// Small helpers and the words shown for the codes of the API.
import { visible } from "./text.js";

export const SEVERITY = { HIGH: ["▲", "สูง"], MEDIUM: ["◆", "ปานกลาง"], INFO: ["●", "ข้อมูล"] };
export const STATUS = { new: "ใหม่", ack: "รับทราบ", false_positive: "แจ้งผิด", true_positive: "ภัยจริง" };
export const UNKNOWN_PROCESS = "ไม่ทราบโปรเซส";
const PROBLEM = {
  unreachable: "ติดต่อ server ไม่ได้ ตรวจว่า server เปิดอยู่ แล้วลองใหม่",
  timeout: "server ใช้เวลาตอบนานเกินไป ลองใหม่อีกครั้ง",
  bad_reply: "อ่านคำตอบของ server ไม่ได้ ลองใหม่อีกครั้ง",
  internal_error: "server เกิดข้อผิดพลาดภายใน ลองใหม่ ถ้ายังเป็นอยู่ให้ดู log ของ server",
  wrong_origin: "server ไม่รับคำขอจากที่อยู่นี้ เปิดหน้าเว็บจากที่อยู่ของ server โดยตรง",
  login_failed: "ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง",
  storage_unavailable: "server อ่านหรือเขียนฐานข้อมูลไม่ได้ในขณะนี้ ลองใหม่อีกครั้ง",
  not_found: "ไม่พบแจ้งเตือนนี้",
  model_unavailable: "server โหลดโมเดลไม่ได้ จึงยังไม่ได้เริ่มตรวจจับ ดูสาเหตุใน log ของ server",
};

export const $ = (id) => document.getElementById(id);

/** A new element. Text always goes in as text, never as HTML. */
export function element(tag, content, className) {
  const node = document.createElement(tag);
  if (content instanceof Node) node.append(content);
  else if (Array.isArray(content)) node.append(...content);
  else if (content !== undefined && content !== null) node.textContent = content;
  if (className) node.className = className;
  return node;
}

export function facts(pairs) {
  return element("dl", pairs.map(([name, value, className]) =>
    element("div", [element("dt", name), element("dd", value, className)])), "facts");
}

export function showScoring(available) {
  $("scoring").hidden = available;
}

export function severityBadge(severity) {
  const [icon, word] = SEVERITY[severity];
  const mark = element("span", icon);
  mark.setAttribute("aria-hidden", "true");
  return element("span", [mark, ` ${word}`], `severity ${severity.toLowerCase()}`);
}

export function describe(error) {
  if (error.code === "rate_limited") return `ลองบ่อยเกินไป รออีก ${error.retryAfter} วินาที`;
  return PROBLEM[error.code] ?? `เกิดข้อผิดพลาด (${visible(error.code ?? error.message)})`;
}
