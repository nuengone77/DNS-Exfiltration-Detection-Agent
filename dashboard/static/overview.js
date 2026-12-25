// The first page: how many alerts, when, which agents answer, and which model decides.
import { api, serverNow } from "./api.js";
import { clearChart, showChart } from "./chart.js";
import { $, SEVERITY, element, facts, showScoring } from "./dom.js";
import { listAddress, since } from "./filters.js";
import { shorten, utcTime, visible } from "./text.js";

function tile(label, value, address, className = "") {
  const number = element("a", value.toLocaleString("en"));
  number.href = address;
  return element("div", [element("dt", label), element("dd", number)], className);
}

export async function loadOverview({ range }, wanted) {
  const summary = await api.summary({ since: since(range, serverNow()) });
  if (!wanted()) return;
  $("overview-range").value = range;
  showScoring(summary.scoring_available);
  const events = element("div", [element("dt", "ชื่อที่ถูกถาม (event)"), element("dd", summary.events.toLocaleString("en"))]);
  $("tiles").replaceChildren(
    ...Object.entries(SEVERITY).map(([level, words]) => tile(words.join(" "), summary.alerts_by_severity[level],
      listAddress({ range, severity: level }), level.toLowerCase())),
    events,
    tile("agent ออนไลน์", summary.agents_online, "#/agents"),
    tile("agent เงียบ", summary.agents_silent, "#/agents"));
  showChart(summary.alerts_over_time);
  const { model } = summary;
  $("model-card").replaceChildren(model
    ? facts([["ชื่อ", visible(model.model_id), "name long"], ["เทรนเมื่อ (UTC)", utcTime(model.created_utc)],
      ["SHA-256 (ย่อ)", shorten(visible(model.model_sha256), 20), "name"]])
    : element("p", "ยังไม่ได้เริ่มตรวจจับ เพราะ server โหลดโมเดลไม่ได้ ดูสาเหตุใน log ของ server"));
}

export function clearOverview() {
  clearChart();
  $("tiles").replaceChildren();
  $("model-card").replaceChildren();
}
