// Knows when the session was last used, in this tab or another one, so that data does not stay
// on screen after the session has ended. The server decides; this only follows its rule.

const IDLE_MS = 30 * 60 * 1000; // contract section 5: a session ends after 30 minutes without use

let lastUse = null; // null while logged out
let channel = null;

export function isIdle(last, now) {
  return last !== null && now - last >= IDLE_MS;
}

export function used(tellOthers = true) {
  lastUse = Date.now();
  if (tellOthers) channel?.postMessage({ type: "used" });
}

export function ended() {
  lastUse = null;
}

export function tell(type, username) {
  channel?.postMessage({ type, username });
}

/** onIdle: the session has run out. onOther: another tab logged in or out. */
export function watchSession({ onIdle, onOther }) {
  channel = new BroadcastChannel("dashboard-session");
  channel.addEventListener("message", ({ data }) => {
    if (data.type !== "used") onOther(data);
    else if (lastUse !== null) used(false);
  });
  const check = () => {
    if (isIdle(lastUse, Date.now())) onIdle();
  };
  setInterval(check, 10_000);
  document.addEventListener("visibilitychange", check); // timers stop while a computer sleeps
}
