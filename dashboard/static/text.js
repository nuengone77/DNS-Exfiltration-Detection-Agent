// Turns values from the API into text that is safe and honest to show.
// Everything an agent sent is attacker-controlled: put the results in the page with
// textContent only, never as HTML and never as a link.

// Control characters and the Unicode marks that hide or reorder text on screen.
const HIDDEN = /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u115f\u1160\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0]/g;

export function visible(value) {
  return String(value).replace(HIDDEN, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
}

/** For notes: keeps line breaks, makes everything else visible. */
export function visibleLines(value) {
  return String(value).split(/\r?\n/).map(visible).join("\n");
}

export function defang(name) {
  return visible(name).replaceAll(".", "[.]");
}

export function shorten(text, max = 48) {
  if (text.length <= max) return text;
  const tail = Math.floor((max - 1) / 3);
  return `${text.slice(0, max - 1 - tail)}…${text.slice(-tail)}`; // the end holds the domain
}

/** How long ago, on the server's clock (milliseconds). */
export function ago(then, now) {
  const s = Math.max(0, Math.round((now - then) / 1000));
  if (s < 60) return `${s} วินาทีก่อน`;
  if (s < 3600) return `${Math.floor(s / 60)} นาทีก่อน`;
  if (s < 86400) return `${Math.floor(s / 3600)} ชั่วโมงก่อน`;
  return `${Math.floor(s / 86400)} วันก่อน`;
}

export function bytes(count) {
  if (count < 1024) return `${count} B`;
  return count < 1024 ** 2 ? `${(count / 1024).toFixed(1)} KB` : `${(count / 1024 ** 2).toFixed(1)} MB`;
}

/** A value from 0 to 1. Rounding must not turn "almost" into a perfect 1 or 0. */
export function ratio(value) {
  if (value === null || value === undefined) return "–";
  if (value > 0.999 && value < 1) return ">0.999";
  if (value > 0 && value < 0.001) return "<0.001";
  return value.toFixed(3);
}

export function utcTime(iso) {
  return iso ? `${iso.slice(0, 10)} ${iso.slice(11, 19)}` : "–";
}
