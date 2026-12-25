// The model that decides: what it is, how it was measured, and what it cannot do.
import { api } from "./api.js";
import { $, element, facts } from "./dom.js";
import { ratio, utcTime, visible } from "./text.js";

function texts(lines) {
  return lines.length ? lines.map((text) => element("li", visible(text), "long")) : [element("li", "ไม่ได้ระบุไว้")];
}

const MEASURE = {
  recall: "ภัยที่จับได้ (recall)",
  fpr: "ชื่อปกติที่ถูกแจ้งผิด (FPR)",
  precision: "แจ้งเตือนที่เป็นภัยจริง (precision)",
};

/** {"recall_at_t_med": 1, "pr_auc": 0.9} -> [["recall", 1, null]] by threshold, and the others apart. */
function sortValidation(validation) {
  const atThreshold = [];
  const other = [];
  for (const [name, value] of Object.entries(validation)) {
    const measure = name.replace(/_at_t_(med|high)$/, "");
    if (measure === name) other.push([name, value]);
    else if (!atThreshold.some(([known]) => known === measure)) {
      atThreshold.push([measure, validation[`${measure}_at_t_med`], validation[`${measure}_at_t_high`]]);
    }
  }
  return { atThreshold, other };
}

export async function loadModel(wanted) {
  const model = await api.model();
  if (!wanted()) return;
  $("model-facts").replaceChildren(facts([
    ["ชื่อ", visible(model.model_id), "name long"], ["วิธี", visible(model.algorithm)],
    ["เทรนเมื่อ (UTC)", utcTime(model.created_utc)], ["เวอร์ชันของตัววัด", visible(model.feature_spec_version)],
    ["SHA-256", visible(model.model_sha256), "name long"]]));
  $("t-med").textContent = model.thresholds.t_med.toFixed(3);
  $("t-high").textContent = model.thresholds.t_high.toFixed(3);
  const { atThreshold, other } = sortValidation(model.validation);
  $("validation-table").hidden = atThreshold.length === 0;
  $("validation-rows").replaceChildren(...atThreshold.map(([name, med, high]) => element("tr", [
    element("td", MEASURE[name] ?? visible(name)), element("td", ratio(med), "number"), element("td", ratio(high), "number")])));
  $("validation-other").replaceChildren(facts(other.map(([name, value]) =>
    [name === "pr_auc" ? "PR-AUC (1 = แยกได้หมด)" : MEASURE[name] ?? visible(name), ratio(value)])));
  $("training-data").replaceChildren(...texts(model.training_data));
  $("limitations").replaceChildren(...texts(model.known_limitations));
}

export function clearModel() {
  for (const id of ["model-facts", "validation-rows", "validation-other", "training-data", "limitations"]) $(id).replaceChildren();
}
