// Login, logout, and which view is open. Each view has its own file.
import { clearList, isShowing, loadList, loadMore, readForm, updateRow } from "./alerts.js";
import { clearAgents, loadAgents } from "./agents.js";
import { api, serverNow } from "./api.js";
import { startChart } from "./chart.js";
import { clearDetail, draftCount, dropDrafts, hasUnsaved, loadDetail, saveTriage, triageFailed } from "./detail.js";
import { $, describe, showScoring } from "./dom.js";
import { listAddress, overviewAddress, readAddress } from "./filters.js";
import { clearModel, loadModel } from "./model.js";
import { clearOverview, loadOverview } from "./overview.js";
import { ended, tell, watchSession } from "./session.js";
import { utcTime } from "./text.js";

const VIEWS = ["login", "overview", "list", "detail", "agents", "model"];
let listAt = "#/alerts"; // where "back to the list" goes
let visit = 0; // a slow answer for a page the analyst has left is ignored
let shown = null; // the address whose data is on screen
let login = 0; // counts logins and logouts, so a late "not logged in" cannot end a new session
let who = null; // null after a reload: the page cannot read the session cookie
const EXPIRED = "การเข้าใช้หมดอายุแล้ว เข้าสู่ระบบอีกครั้งเพื่อกลับไปหน้าเดิม";

function show(view) {
  for (const name of VIEWS) $(name).hidden = name !== view;
  $("logout").hidden = $("pages").hidden = view === "login";
  $("fresh").hidden = view === "login" || view === "detail"; // reloading would drop a typed note
  for (const link of $("pages").children) {
    if (link.dataset.view === (view === "detail" ? "list" : view)) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  $("loading").hidden = true;
}

function problem(text) {
  $("problem-text").textContent = text;
  $("problem").hidden = text === "";
  if (text) $("problem").scrollIntoView({ block: "nearest" }); // "load more" is far below it
}

function toLogin(reason = "") {
  visit += 1;
  login += 1;
  shown = null;
  ended();
  // Nothing stays on screen or in the page after the session ends.
  for (const clear of [clearOverview, clearList, clearDetail, clearAgents, clearModel]) clear();
  showScoring(true);
  problem("");
  show("login");
  $("refresh").disabled = false;
  $("login-problem").textContent = "";
  $("login-why").textContent = reason && draftCount() ? `${reason} หมายเหตุที่พิมพ์ค้างไว้ยังอยู่ ถ้าไม่ปิดหรือโหลดหน้านี้ใหม่` : reason;
  $(who && reason ? "password" : "username").focus();
}

/** The session ran out: say why, and keep the address and the typed notes. */
function toLoginAgain() {
  if (who) $("username").value = who;
  toLogin(EXPIRED);
}

function loggedOut() {
  who = null;
  $("username").value = "";
  toLogin();
  dropDrafts(); // after toLogin, which keeps what is in the form
}

/** Run a task; a lost session leads to the login page, any other error to a message. */
async function attempt(task, failed = (error) => problem(describe(error))) {
  const mine = login;
  try {
    await task();
    return true;
  } catch (error) {
    if (error.status !== 401) failed(error);
    else if (mine !== login) return false;
    else if (shown === null && who === null) toLogin(); // the first visit: nothing has expired
    else toLoginAgain();
    return false;
  }
}

async function load(address, reload, wanted) {
  if (address.view === "detail") return loadDetail(address.id);
  if (address.view === "overview") return loadOverview(address, wanted);
  if (address.view === "agents") return loadAgents(wanted);
  if (address.view === "model") return loadModel(wanted);
  if (!reload && isShowing(address.filters)) return "kept"; // back from an alert: same rows, same place
  return loadList(address.filters);
}

async function openAddress({ reload = false } = {}) {
  const mine = ++visit;
  const wanted = () => mine === visit;
  const address = readAddress(location.hash);
  const { view } = address;
  const at = location.hash;
  const moved = $(view).hidden;
  const slow = setTimeout(() => { $("loading").hidden = !wanted(); }, 400);
  problem("");
  if (view === "list") $("back").href = listAt = listAddress(address.filters);
  $("refresh").disabled = true;
  await attempt(async () => {
    const result = await load(address, reload, wanted);
    if (!wanted()) return;
    show(view);
    shown = at;
    if (result !== "kept") $("updated").textContent = `ข้อมูล ณ ${utcTime(new Date(serverNow()).toISOString())} UTC`;
    if (!moved || result === "kept") return;
    scrollTo(0, 0);
    $(view).querySelector("h2").focus({ preventScroll: true });
  }, (error) => {
    if (!wanted()) return;
    // Old data may stay only if it answers the same address; the time beside it tells its age.
    // An alert is never kept: its form would no longer belong to a loaded alert.
    const keep = shown === at && !moved && view !== "detail";
    show(keep ? view : null);
    if (!keep) shown = "";
    problem(describe(error));
  });
  clearTimeout(slow);
  if (wanted()) $("refresh").disabled = false;
}

$("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("login-problem").textContent = "";
  $("login-button").disabled = true;
  try {
    const { username } = await api.login($("username").value.trim(), $("password").value);
    if (who && who !== username) dropDrafts(); // they belong to someone else
    who = username;
    login += 1;
    tell("login", username);
    $("password").value = "";
    await openAddress({ reload: true });
  } catch (error) {
    $("login-problem").textContent = describe(error);
  } finally {
    $("password").value = "";
    $("login-button").disabled = false;
  }
});

$("logout").addEventListener("click", () => attempt(async () => {
  if (hasUnsaved() && !confirm("มีหมายเหตุที่ยังไม่บันทึก ถ้าออกจากระบบข้อความจะหาย ออกเลยไหม")) return;
  await api.logout();
  tell("logout");
  loggedOut();
}, (error) => problem(`ออกจากระบบไม่สำเร็จ: ${describe(error)}`))); // still logged in, so say so

$("filters").addEventListener("submit", (event) => {
  event.preventDefault();
  const wanted = listAddress(readForm());
  if (wanted === location.hash) openAddress({ reload: true });
  else location.hash = wanted;
});
$("filters").addEventListener("change", () => $("filters").requestSubmit());
$("clear").addEventListener("click", () => { location.hash = "#/alerts"; });
$("overview-range").addEventListener("change", () => { location.hash = overviewAddress($("overview-range").value); });

$("more").addEventListener("click", async () => {
  $("more").disabled = true;
  await attempt(loadMore);
  $("more").disabled = false;
});

$("triage").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("triage-save").disabled = true;
  $("note").readOnly = true; // text typed while saving would be lost
  await attempt(async () => {
    const alert = await saveTriage();
    if (alert) updateRow(alert);
  }, triageFailed);
  $("note").readOnly = false;
  $("triage-save").disabled = false;
});

$("refresh").addEventListener("click", () => openAddress({ reload: true }));
$("retry").addEventListener("click", () => openAddress({ reload: true }));
addEventListener("hashchange", () => openAddress());
addEventListener("beforeunload", (event) => {
  if (hasUnsaved()) event.preventDefault(); // the browser asks before the text is lost
});
watchSession({
  onIdle() {
    if ($("login").hidden) toLoginAgain();
  },
  onOther({ type, username }) {
    if (type === "logout") return loggedOut();
    if (who && who !== username) {
      clearDetail(); // which keeps the form as a draft, so drop the drafts after it
      dropDrafts();
    }
    who = username;
    login += 1;
    openAddress({ reload: true });
  },
});
startChart();
openAddress();
