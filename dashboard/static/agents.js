// The agents: who still answers, and whether data was lost on the way.
import { api, serverNow } from "./api.js";
import { $, element } from "./dom.js";
import { listAddress } from "./filters.js";
import { ago, bytes, utcTime, visible } from "./text.js";

const MODE = { all: "ส่งทุกชื่อ", prefilter: "กรองก่อนส่ง" };

function state(agent) {
  if (!agent.silent) return element("span", "● ออนไลน์", "state good");
  return element("span", agent.last_heartbeat_utc ? "■ เงียบ" : "■ ยังไม่เคยติดต่อ", "state silent");
}

/** A loss counter: anything above 0 is marked with a sign as well as weight. */
function loss(count) {
  if (count === null) return element("td", "–", "number");
  return element("td", count ? `⚠ ${count.toLocaleString("en")}` : "0", count ? "number lost" : "number");
}

function row(agent) {
  const name = element("a", visible(agent.agent_id));
  name.href = listAddress({ range: "24h", agent_id: agent.agent_id });
  name.title = "ดูแจ้งเตือนของเครื่องนี้";
  const last = agent.last_heartbeat_utc;
  const filtered = agent.prefilter_dropped;
  const cut = element("td", filtered ? Object.values(filtered).reduce((a, b) => a + b, 0).toLocaleString("en") : "–", "number");
  if (filtered) cut.title = Object.entries(filtered).map(([rule, count]) => `${rule}: ${count}`).join(", ");
  return element("tr", [
    element("td", name), element("td", state(agent)),
    element("td", last ? `${utcTime(last)} (${ago(Date.parse(last), serverNow())})` : "–", "time"),
    element("td", MODE[agent.forward_mode] ?? "–"),
    element("td", agent.spool_bytes === null ? "–" : bytes(agent.spool_bytes), "number"),
    loss(agent.events_dropped), loss(agent.gap_events), cut,
    element("td", visible(agent.agent_version ?? "–")),
  ]);
}

export async function loadAgents(wanted) {
  const { agents } = await api.agents();
  if (!wanted()) return;
  $("agent-rows").replaceChildren(...agents.map(row));
  $("agents-table").hidden = agents.length === 0;
  $("agents-empty").hidden = agents.length > 0;
  const silent = agents.filter((a) => a.silent).length;
  $("agents-count").textContent = agents.length ? `ออนไลน์ ${agents.length - silent} เงียบ ${silent} จากทั้งหมด ${agents.length} เครื่อง` : "";
}

export function clearAgents() {
  $("agent-rows").replaceChildren();
  $("agents-count").textContent = "";
}
