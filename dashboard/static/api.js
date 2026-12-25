// The only file that talks to the server. Same origin only; the session is an HttpOnly
// cookie, so no script here can read it.

import { used } from "./session.js";

const TIMEOUT_MS = 20_000;

export class ApiError extends Error {
  constructor(status, code, retryAfter = 0) {
    super(code);
    this.status = status;
    this.code = code;
    this.retryAfter = retryAfter;
  }
}

let clockDifference = 0; // server minus this computer, in milliseconds

/** The server's clock, so a wrong clock on this computer cannot hide recent alerts. */
export function serverNow() {
  return Date.now() + clockDifference;
}

async function request(method, path, body) {
  let reply;
  try {
    reply = await fetch(path, {
      method,
      credentials: "same-origin",
      headers: body === undefined ? {} : { "Content-Type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch (error) {
    throw new ApiError(0, error.name === "TimeoutError" ? "timeout" : "unreachable");
  }
  const date = Date.parse(reply.headers.get("Date") ?? "");
  if (!Number.isNaN(date)) clockDifference = date - Date.now();
  let data = null;
  try {
    data = await reply.json();
  } catch (error) {
    if (error.name === "TimeoutError") throw new ApiError(0, "timeout");
    if (reply.ok) throw new ApiError(reply.status, "bad_reply");
  }
  if (!reply.ok) {
    throw new ApiError(reply.status, data?.error?.code ?? `http_${reply.status}`, Number(reply.headers.get("Retry-After")) || 0);
  }
  if (path !== "/auth/logout") used();
  return data;
}

function withQuery(path, values = {}) {
  const query = new URLSearchParams(Object.entries(values).filter(([, v]) => v !== undefined && v !== null && v !== ""));
  return query.size ? `${path}?${query}` : path;
}

export const api = {
  login: (username, password) => request("POST", "/auth/login", { username, password }),
  logout: () => request("POST", "/auth/logout"),
  summary: (values) => request("GET", withQuery("/api/v1/summary", values)),
  alerts: (values) => request("GET", withQuery("/api/v1/alerts", values)),
  alert: (id) => request("GET", `/api/v1/alerts/${encodeURIComponent(id)}`),
  triage: (id, form) => request("POST", `/api/v1/alerts/${encodeURIComponent(id)}/triage`, form),
  agents: () => request("GET", "/api/v1/agents"),
  model: () => request("GET", "/api/v1/model"),
};
