"use strict";

const codeInput = document.querySelector("#code-input");
const analyzeButton = document.querySelector("#analyze-button");
const uploadInput = document.querySelector("#file-input");
const lineNumbers = document.querySelector("#line-numbers");
const lineCount = document.querySelector("#line-count");
const requestError = document.querySelector("#request-error");
const findingsList = document.querySelector("#findings-list");
const findingsCaption = document.querySelector("#findings-caption");
const findingCount = document.querySelector("#finding-count");
const detailPlaceholder = document.querySelector("#detail-placeholder");
const detailContent = document.querySelector("#detail-content");
const reportMarkdown = document.querySelector("#report-markdown");
const downloadButton = document.querySelector("#download-report");
const scanState = document.querySelector("#scan-state");
const fileLabel = document.querySelector("#file-label");

let latestReport = null;
let currentFindings = [];
let selectedFindingIndex = null;

function setText(element, value, fallback = "Not provided") {
  element.textContent = value === null || value === undefined || value === ""
    ? fallback
    : String(value);
}

function makeElement(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = String(text);
  return element;
}

function updateLineNumbers() {
  const count = codeInput.value ? codeInput.value.split("\n").length : 1;
  lineNumbers.textContent = Array.from({ length: count }, (_, index) => index + 1).join("\n");
  lineCount.textContent = `${codeInput.value ? count : 0} ${count === 1 ? "line" : "lines"}`;
}

function setScanState(kind, label) {
  scanState.className = `scan-state ${kind}`;
  scanState.replaceChildren(makeElement("span", "state-dot"), document.createTextNode(` ${label}`));
}

function resetOutput() {
  currentFindings = [];
  selectedFindingIndex = null;
  requestError.hidden = true;
  requestError.textContent = "";
  findingsList.replaceChildren();
  findingsList.append(makeEmptyState("No analysis yet", "Submit Python source to see actual findings from the API."));
  detailContent.hidden = true;
  detailContent.replaceChildren();
  detailPlaceholder.hidden = false;
  for (const id of [
    "total-findings",
    "critical-count",
    "high-count",
    "medium-count",
    "low-count",
    "info-count",
    "verified-count",
  ]) {
    setText(document.getElementById(id), "—");
  }
  setText(findingCount, "—");
  setText(findingsCaption, "Run an analysis to view findings.");
  reportMarkdown.textContent = "Run an analysis to receive the Markdown report from the CodeRed API.";
  latestReport = null;
  downloadButton.disabled = true;
  setScanState("idle", "Awaiting analysis");
}

function makeEmptyState(title, description) {
  const wrapper = makeElement("div", "empty-state");
  wrapper.append(
    makeElement("span", "empty-icon", "⌕"),
    makeElement("strong", "", title),
    makeElement("span", "", description),
  );
  return wrapper;
}

function severityClass(severity) {
  const normalized = String(severity || "").toUpperCase();
  if (normalized === "HIGH" || normalized === "CRITICAL") return "severity-high";
  if (normalized === "MEDIUM") return "severity-medium";
  if (normalized === "LOW") return "severity-low";
  return "severity-info";
}

function verificationClass(status) {
  const normalized = String(status || "").toUpperCase();
  if (normalized === "VERIFIED") return "verification-verified";
  if (normalized === "UNVERIFIED") return "verification-unverified";
  return "verification-false_positive";
}

function renderFindings(findings, scanError = null) {
  currentFindings = Array.isArray(findings) ? findings : [];
  findingsList.replaceChildren();
  findingCount.textContent = scanError ? "—" : String(currentFindings.length);
  findingsCaption.textContent = scanError
    ? "Findings are unavailable because the scan failed."
    : currentFindings.length
      ? "Select a finding to inspect evidence and recommendations."
      : "The API returned no findings.";

  if (!currentFindings.length) {
    findingsList.append(scanError
      ? makeEmptyState("Analysis unavailable", "The backend scan failed. No conclusion about findings can be drawn.")
      : makeEmptyState("No findings reported", "This analysis returned no findings. That does not guarantee the code is secure."));
    renderSummary(currentFindings);
    if (scanError) {
      for (const id of [
        "total-findings",
        "critical-count",
        "high-count",
        "medium-count",
        "low-count",
        "info-count",
        "verified-count",
      ]) {
        document.getElementById(id).textContent = "—";
      }
    }
    return;
  }

  currentFindings.forEach((finding, index) => {
    const item = makeElement("button", "finding-item");
    item.type = "button";
    item.setAttribute("aria-pressed", "false");
    item.addEventListener("click", () => selectFinding(index));

    const top = makeElement("span", "finding-topline");
    top.append(
      makeElement("span", "finding-issue", finding.issue_id || "Finding"),
      makeElement("span", `severity-badge ${severityClass(finding.severity)}`, finding.severity || "Unknown"),
    );
    const description = makeElement("span", "finding-title", finding.issue_text || "Description not provided.");
    description.title = finding.issue_text || "";
    const meta = makeElement("span", "finding-meta");
    meta.append(
      makeElement("span", "verification-badge " + verificationClass(finding.verification_status), finding.verification_status || "UNVERIFIED"),
      makeElement("span", "", `Line ${finding.line_number ?? "—"}`),
      makeElement("span", "confidence-badge", `${finding.confidence || "Unknown"} confidence`),
    );
    item.append(top, description, meta);
    findingsList.append(item);
  });
  renderSummary(currentFindings);
  selectFinding(0);
}

function renderSummary(findings) {
  const countSeverity = (severity) => findings.filter((finding) =>
    String(finding.severity || "").toUpperCase() === severity,
  ).length;
  document.querySelector("#total-findings").textContent = String(findings.length);
  document.querySelector("#critical-count").textContent = String(countSeverity("CRITICAL"));
  document.querySelector("#high-count").textContent = String(countSeverity("HIGH"));
  document.querySelector("#medium-count").textContent = String(countSeverity("MEDIUM"));
  document.querySelector("#low-count").textContent = String(countSeverity("LOW"));
  document.querySelector("#info-count").textContent = String(countSeverity("INFO"));
  document.querySelector("#verified-count").textContent = String(
    findings.filter((finding) => finding.verification_status === "VERIFIED").length,
  );
}

function addDetailBlock(container, title, content, options = {}) {
  const block = makeElement("section", "detail-block");
  block.append(makeElement("h4", "", title));
  if (options.code) {
    block.append(makeElement("pre", options.diff ? "diff-code" : "source-code", content));
  } else {
    block.append(makeElement("p", options.className || "", content || "Not provided."));
  }
  container.append(block);
  return block;
}

function addPatchResults(container, patch) {
  const grid = makeElement("div", "patch-grid");
  const rescanError = patch.bandit_rescan && patch.bandit_rescan.error;
  let syntaxValue = patch.syntax_valid === true ? "Passed" :
    patch.syntax_valid === false ? "Failed" : "Not reported";
  let rescanValue = "Not run or not reported";
  let findingValue = "Not evaluated";

  if (patch.status === "UNSUPPORTED") {
    syntaxValue = "Not attempted";
    rescanValue = "Not run";
  } else {
    if (rescanError) rescanValue = `Failed: ${rescanError}`;
    else if (patch.bandit_rescan && Array.isArray(patch.bandit_rescan.findings)) {
      rescanValue = `Completed · ${patch.bandit_rescan.findings.length} findings`;
    }

    if (patch.original_finding_removed === true) findingValue = "No — removed by rescan";
    else if (patch.original_finding_removed === false && patch.bandit_rescan &&
      !patch.bandit_rescan.error && Array.isArray(patch.bandit_rescan.findings)) {
      findingValue = "Yes — still reported";
    }
  }

  for (const [label, value] of [
    ["Status", patch.status || "Not reported"],
    ["Syntax validation", syntaxValue],
    ["Bandit rescan", rescanValue],
    ["Original finding", findingValue],
  ]) {
    const result = makeElement("div", "patch-result");
    result.append(makeElement("span", "", label), makeElement("strong", "", value));
    grid.append(result);
  }
  container.append(grid);

  const notice = patch.status === "UNSUPPORTED"
    ? patch.message || "No supported patch was generated."
    : patch.status === "VALIDATED"
      ? "Syntax and Bandit checks passed. This does not prove behavioral correctness or guarantee security."
      : patch.status === "VALIDATION_FAILED"
        ? patch.message || "Patch validation failed."
        : patch.status === "PATCH_GENERATED"
          ? patch.message || "Patch generated; review is required."
          : patch.message || "Patch result is incomplete.";
  container.append(makeElement("p", "patch-notice", notice));

  if (patch.status !== "UNSUPPORTED" && typeof patch.proposed_patch === "string" && patch.proposed_patch) {
    addDetailBlock(container, "Proposed unified diff", patch.proposed_patch, { code: true, diff: true });
  } else if (patch.status === "UNSUPPORTED") {
    container.append(makeElement("p", "patch-notice unsupported-note", "No proposed diff is available."));
  }
}

function renderFindingDetail(finding) {
  detailPlaceholder.hidden = true;
  detailContent.hidden = false;
  detailContent.replaceChildren();

  const remediation = isRecord(finding.remediation)
    ? finding.remediation
    : {};
  const patch = isRecord(finding.patch) ? finding.patch : {};
  const suggestionsResult = isRecord(finding.test_suggestions)
    ? finding.test_suggestions
    : {};

  const heading = makeElement("header", "detail-header");
  const titleGroup = document.createElement("div");
  titleGroup.append(
    makeElement("h3", "", `${finding.issue_id || "Finding"} · ${finding.severity || "Unknown"}`),
    makeElement("p", "detail-subtitle", finding.issue_text || "Description not provided."),
    makeElement("span", "detail-line", `Line ${finding.line_number ?? "—"} · ${finding.confidence || "Unknown"} confidence`),
  );
  heading.append(
    titleGroup,
    makeElement("span", `verification-badge ${verificationClass(finding.verification_status)}`, finding.verification_status || "UNVERIFIED"),
  );
  detailContent.append(heading);

  addDetailBlock(detailContent, "Original source line", remediation.affected_line, { code: true });
  addDetailBlock(detailContent, "Security explanation", remediation.explanation);
  addDetailBlock(detailContent, "Potential danger", remediation.danger);
  addDetailBlock(detailContent, "Suggested remediation", remediation.suggested_alternative);
  addDetailBlock(detailContent, "Why this alternative helps", remediation.why_alternative_helps);

  const notice = remediation.recommendation_notice;
  if (notice) detailContent.append(makeElement("div", "detail-callout", notice));

  const patchBlock = makeElement("section", "detail-block");
  patchBlock.append(makeElement("h4", "", "Patch validation"));
  addPatchResults(patchBlock, patch);
  detailContent.append(patchBlock);

  const testsBlock = makeElement("section", "detail-block");
  testsBlock.append(makeElement("h4", "", "Suggested security tests"));
  const executionStatus = suggestionsResult.execution_status || "Not reported";
  const statusText = suggestionsResult.status
    ? `${suggestionsResult.status} · execution ${executionStatus}`
    : "Test suggestions not provided.";
  testsBlock.append(makeElement("p", "detail-subtitle", statusText));
  const suggestions = Array.isArray(suggestionsResult.suggestions)
    ? suggestionsResult.suggestions.filter(isRecord)
    : [];
  if (executionStatus === "NOT_RUN") {
    const executionNotice = suggestions.length
      ? "Generated scenarios only — no tests were executed."
      : "No test scenarios were returned; no tests were executed.";
    testsBlock.append(makeElement("div", "detail-callout", executionNotice));
  }
  if (suggestions.length) {
    suggestions.forEach((suggestion) => {
      const card = makeElement("article", "test-suggestion");
      card.append(makeElement("strong", "", suggestion.test_name || "Suggested scenario"));
      for (const [label, key] of [
        ["Purpose", "purpose"],
        ["Scenario", "input_or_scenario"],
        ["Expected behavior", "expected_behavior"],
        ["Security property", "security_property"],
      ]) {
        if (suggestion[key]) card.append(makeElement("p", "", `${label}: ${suggestion[key]}`));
      }
      if (suggestion.developer_review_required) {
        card.append(makeElement("p", "unsupported-note", "Developer review required."));
      }
      testsBlock.append(card);
    });
  } else {
    testsBlock.append(makeElement(
      "p",
      "",
      suggestionsResult.message || "No test suggestions were returned for this finding.",
    ));
  }
  detailContent.append(testsBlock);
}

function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function selectFinding(index) {
  const finding = currentFindings[index];
  if (!finding) return;
  selectedFindingIndex = index;
  findingsList.querySelectorAll(".finding-item").forEach((item, itemIndex) => {
    const selected = itemIndex === index;
    item.classList.toggle("selected", selected);
    item.setAttribute("aria-pressed", String(selected));
  });
  renderFindingDetail(finding);
}

async function analyzeCode() {
  const code = codeInput.value;
  requestError.hidden = true;
  requestError.textContent = "";
  if (!code.trim()) {
    requestError.textContent = "Paste Python source or upload a .py file before analyzing.";
    requestError.hidden = false;
    codeInput.focus();
    return;
  }

  resetOutput();
  analyzeButton.disabled = true;
  analyzeButton.querySelector(".button-label").textContent = "Analyzing…";
  setScanState("running", "Analysis in progress");
  try {
    const response = await fetch("/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json", "Accept": "application/json" },
      body: JSON.stringify({ code }),
    });
    const responseText = await response.text();
    let payload;
    try {
      payload = responseText ? JSON.parse(responseText) : {};
    } catch {
      throw new Error(`The API returned an unreadable response (HTTP ${response.status}).`);
    }
    if (!response.ok) {
      const detail = payload.detail
        ? (typeof payload.detail === "string" ? payload.detail : JSON.stringify(payload.detail))
        : `Request failed with HTTP ${response.status}.`;
      throw new Error(detail);
    }
    if (!payload.analysis || typeof payload.analysis !== "object") {
      throw new Error("The API response did not contain an analysis object.");
    }

    const analysis = payload.analysis;
    if (typeof analysis.report === "string") {
      latestReport = analysis.report;
      reportMarkdown.textContent = latestReport;
      downloadButton.disabled = false;
    } else {
      latestReport = null;
      reportMarkdown.textContent = "The API response did not include a Markdown report.";
      downloadButton.disabled = true;
    }

    renderFindings(analysis.findings, analysis.error || null);
    if (analysis.error) {
      setScanState("failed", "Scan failed");
      requestError.textContent = `Analysis completed with a backend scan error: ${analysis.error}`;
      requestError.hidden = false;
    } else {
      setScanState("complete", "Analysis complete");
    }
  } catch (error) {
    setScanState("failed", "Request failed");
    requestError.textContent = error instanceof Error
      ? error.message
      : "Could not connect to the CodeRed API.";
    requestError.hidden = false;
  } finally {
    analyzeButton.disabled = false;
    analyzeButton.querySelector(".button-label").textContent = "Analyze code";
  }
}

async function loadPythonFile(event) {
  const file = event.target.files && event.target.files[0];
  if (!file) return;
  if (!file.name.toLowerCase().endsWith(".py")) {
    requestError.textContent = "Choose a Python .py file.";
    requestError.hidden = false;
    uploadInput.value = "";
    return;
  }
  try {
    codeInput.value = await file.text();
    fileLabel.textContent = file.name;
    requestError.hidden = true;
    updateLineNumbers();
    resetOutput();
  } catch {
    requestError.textContent = "The selected file could not be read.";
    requestError.hidden = false;
  }
}

function downloadMarkdown() {
  if (typeof latestReport !== "string") return;
  const blob = new Blob([latestReport], { type: "text/markdown;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = "codered-security-review.md";
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

codeInput.addEventListener("input", updateLineNumbers);
codeInput.addEventListener("scroll", () => { lineNumbers.scrollTop = codeInput.scrollTop; });
uploadInput.addEventListener("change", loadPythonFile);
document.querySelector(".upload-button").addEventListener("keydown", (event) => {
  if (event.key === "Enter" || event.key === " ") {
    event.preventDefault();
    uploadInput.click();
  }
});
analyzeButton.addEventListener("click", analyzeCode);
downloadButton.addEventListener("click", downloadMarkdown);
updateLineNumbers();
