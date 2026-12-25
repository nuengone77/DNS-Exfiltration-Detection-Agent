// Which page is open and its filters, kept in the part of the address after "#", which the
// browser never sends to the server. No page access here, so tests can run this file alone.

export const RANGES = { "1h": 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400, all: null };
export const DEFAULT_RANGE = "24h";
const NAMES = ["severity", "status", "agent_id", "registered_domain"];
const ALLOWED = {
  severity: ["HIGH", "MEDIUM", "INFO"],
  status: ["new", "ack", "false_positive", "true_positive"],
};

/** "#/alerts/a-000001" -> {view: "detail", id}; an unknown address opens the overview. */
export function readAddress(hash) {
  const [path, query = ""] = hash.replace(/^#/, "").split("?");
  const detail = /^\/alerts\/(a-[0-9]{6,15})$/.exec(path);
  if (detail) return { view: "detail", id: detail[1] };
  if (path === "/agents" || path === "/model") return { view: path.slice(1) };
  const values = new URLSearchParams(query);
  const range = Object.hasOwn(RANGES, values.get("range")) ? values.get("range") : DEFAULT_RANGE;
  // No "all" in the overview: its chart would start in 1970.
  if (!/^\/alerts(\/|$)/.test(path)) return { view: "overview", range: range === "all" ? DEFAULT_RANGE : range };
  const filters = { range };
  for (const name of NAMES) {
    const value = values.get(name) ?? "";
    filters[name] = ALLOWED[name] && !ALLOWED[name].includes(value) ? "" : value;
  }
  return { view: "list", filters };
}

export function listAddress(filters) {
  const query = new URLSearchParams();
  if (filters.range !== DEFAULT_RANGE) query.set("range", filters.range);
  for (const name of NAMES) if (filters[name]) query.set(name, filters[name]);
  return query.size ? `#/alerts?${query}` : "#/alerts";
}

export function overviewAddress(range) {
  return range === DEFAULT_RANGE ? "#/overview" : `#/overview?range=${range}`;
}

/** Start of the range on the server's clock (milliseconds), as contract time. */
export function since(range, serverNow) {
  return RANGES[range] === null ? undefined : new Date(serverNow - RANGES[range] * 1000).toISOString();
}

/** Accepts a domain copied from this page: "Evil-Lab[.]test." -> "evil-lab.test" */
export function cleanDomain(text) {
  return text.trim().toLowerCase().replaceAll("[.]", ".").replace(/\.$/, "");
}
