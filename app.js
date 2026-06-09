import { createMappingFile, restoreCode, sanitizeCode } from "./sanitizer.js";
import { TRANSLATIONS } from "./translations.js";

const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => [...document.querySelectorAll(selector)];
const LANGUAGE_KEY = "code-sanitize-language";
const LEGACY_LANGUAGE_KEY = "safe-coder-language";

const input = $("#code-input");
const output = $("#code-output");
const restoreInput = $("#restore-input");
const restoreOutput = $("#restore-output");
const blacklistList = $("#blacklist-list");
const toast = $("#toast");
let currentMappings = [];
let loadedMappings = [];
let blacklistLoaded = false;
let currentFilename = "sanitized-code.txt";
let currentLanguage = (readStorage(LANGUAGE_KEY) || readStorage(LEGACY_LANGUAGE_KEY)) === "fa" ? "fa" : "en";
let mappingLabel = null;
let toastTimer;

function readStorage(key) {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

function writeStorage(key, value) {
  try {
    localStorage.setItem(key, value);
    return true;
  } catch {
    return false;
  }
}

function t(key, variables = {}) {
  const template = TRANSLATIONS[currentLanguage][key] || TRANSLATIONS.en[key] || key;
  return Object.entries(variables).reduce(
    (value, [name, replacement]) => value.replaceAll(`{${name}}`, String(replacement)),
    template
  );
}

function applyLanguage(language) {
  currentLanguage = language === "fa" ? "fa" : "en";
  writeStorage(LANGUAGE_KEY, currentLanguage);
  document.documentElement.lang = currentLanguage;
  document.documentElement.dir = currentLanguage === "fa" ? "rtl" : "ltr";
  document.title = t("pageTitle");

  $$("[data-i18n]").forEach((element) => {
    element.textContent = t(element.dataset.i18n);
  });
  $$("[data-i18n-placeholder]").forEach((element) => {
    element.placeholder = t(element.dataset.i18nPlaceholder);
  });
  $$("[data-i18n-aria-label]").forEach((element) => {
    element.setAttribute("aria-label", t(element.dataset.i18nAriaLabel));
  });
  $$(".language-button").forEach((button) => {
    button.classList.toggle("active", button.dataset.language === currentLanguage);
  });

  updateToggleAllLabel();
  updateBlacklistCount();
  updateBlacklistRowTranslations();
  renderMappingLabel();
}

function showToast(message) {
  toast.textContent = message;
  toast.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove("show"), 2200);
}

function lineNumbers(value) {
  const count = Math.max(1, value.split("\n").length);
  return Array.from({ length: count }, (_, index) => String(index + 1).padStart(2, "0")).join("\n");
}

function syncLines(textarea, element) {
  element.textContent = lineNumbers(textarea.value);
  element.scrollTop = textarea.scrollTop;
}

function getOptions() {
  return Object.fromEntries(
    $$("[data-option]").map((checkbox) => [checkbox.dataset.option, checkbox.checked])
  );
}

function parseBlacklistDocument(data) {
  if (
    data?.format !== "code-sanitize-blacklist" ||
    data?.version !== 2 ||
    !Array.isArray(data.mappings)
  ) {
    throw new TypeError("invalid blacklist");
  }

  const mappings = data.mappings.map((entry) => ({
    source: String(entry?.source ?? "").trim(),
    replacement: String(entry?.replacement ?? "").trim()
  }));
  const seenSources = new Set();
  const seenReplacements = new Set();

  for (const mapping of mappings) {
    if (
      !mapping.source ||
      !mapping.replacement ||
      mapping.source === mapping.replacement ||
      seenSources.has(mapping.source) ||
      seenReplacements.has(mapping.replacement)
    ) {
      throw new TypeError("invalid blacklist mapping");
    }
    seenSources.add(mapping.source);
    seenReplacements.add(mapping.replacement);
  }
  return mappings;
}

function createBlacklistRow(mapping = {}, fromFile = false) {
  const row = document.createElement("div");
  row.className = "mapping-row";
  row.dataset.fromFile = String(fromFile);

  let source;
  if (fromFile) {
    source = document.createElement("span");
    source.className = "mapping-source-label";
    source.textContent = mapping.source;
    source.title = mapping.source;
    row.dataset.source = mapping.source;
  } else {
    source = document.createElement("input");
    source.className = "mapping-source";
    source.type = "text";
    source.value = mapping.source || "";
    source.autocomplete = "off";
    source.spellcheck = false;
  }

  const replacement = document.createElement("input");
  replacement.className = "mapping-replacement";
  replacement.type = "text";
  replacement.value = mapping.replacement || "";
  replacement.autocomplete = "off";
  replacement.spellcheck = false;

  let rowAction;
  if (fromFile) {
    rowAction = document.createElement("span");
    rowAction.className = "mapping-file-badge";
    rowAction.textContent = "JSON";
  } else {
    rowAction = document.createElement("button");
    rowAction.className = "remove-mapping";
    rowAction.type = "button";
    rowAction.textContent = "×";
    rowAction.addEventListener("click", () => {
      row.remove();
      updateBlacklistCount();
    });
  }

  if (!fromFile) {
    source.addEventListener("input", () => row.classList.remove("invalid"));
  }
  replacement.addEventListener("input", () => row.classList.remove("invalid"));
  row.append(source, replacement, rowAction);
  return row;
}

function renderBlacklistMappings(mappings) {
  blacklistList.replaceChildren();
  for (const mapping of mappings) {
    blacklistList.append(createBlacklistRow(mapping, true));
  }
  blacklistLoaded = true;
  $("#sanitize-button").disabled = false;
  updateBlacklistCount();
  updateBlacklistRowTranslations();
}

function getActiveBlacklistMappings() {
  const mappings = [];
  const seenSources = new Set();
  const seenReplacements = new Set();
  let invalid = false;

  for (const row of $$("#blacklist-list .mapping-row")) {
    const fromFile = row.dataset.fromFile === "true";
    const source = fromFile
      ? row.dataset.source
      : row.querySelector(".mapping-source").value.trim();
    const replacement = row.querySelector(".mapping-replacement").value.trim();

    if (!fromFile && !source && !replacement) {
      row.classList.remove("invalid");
      continue;
    }

    const rowInvalid = (
      !source ||
      !replacement ||
      source === replacement ||
      seenSources.has(source) ||
      seenReplacements.has(replacement)
    );
    row.classList.toggle("invalid", rowInvalid);
    if (rowInvalid) {
      invalid = true;
      continue;
    }

    seenSources.add(source);
    seenReplacements.add(replacement);
    mappings.push({ source, replacement });
  }

  if (invalid) throw new TypeError("invalid blacklist mapping");
  return mappings;
}

function updateBlacklistCount() {
  const fileCount = $$('#blacklist-list .mapping-row[data-from-file="true"]').length;
  const sessionCount = $$('#blacklist-list .mapping-row[data-from-file="false"]').length;
  $("#blacklist-count").textContent = t("mappingCount", { file: fileCount, session: sessionCount });
}

function updateBlacklistRowTranslations() {
  $$("#blacklist-list .mapping-source").forEach((field) => {
    field.placeholder = t("sourcePlaceholder");
  });
  $$("#blacklist-list .mapping-replacement").forEach((field) => {
    field.placeholder = t("replacementPlaceholder");
  });
  $$("#blacklist-list .remove-mapping").forEach((button) => {
    button.title = t("removeMapping");
    button.setAttribute("aria-label", t("removeMapping"));
  });
}

async function loadBlacklist(showSuccess = false) {
  blacklistLoaded = false;
  $("#sanitize-button").disabled = true;
  const loading = document.createElement("p");
  loading.className = "mapping-empty";
  loading.textContent = t("loadingBlacklist");
  blacklistList.replaceChildren(loading);
  updateBlacklistCount();

  try {
    const response = await fetch("./blacklist.json", { cache: "no-store" });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    renderBlacklistMappings(parseBlacklistDocument(await response.json()));
    if (showSuccess) showToast(t("blacklistReloaded"));
  } catch {
    const error = document.createElement("p");
    error.className = "mapping-empty error";
    error.textContent = t("blacklistLoadFailed");
    blacklistList.replaceChildren(error);
    showToast(t("blacklistLoadFailed"));
  }
}

function updateToggleAllLabel() {
  const boxes = $$("[data-option]");
  $("#toggle-all").textContent = t(boxes.every((box) => box.checked) ? "clearAll" : "selectAll");
}

function renderMappingLabel() {
  const label = $("#map-label");
  if (!mappingLabel) {
    label.textContent = t("loadMapping");
  } else if (mappingLabel.type === "session") {
    label.textContent = t("sessionMappingLabel", { count: mappingLabel.count });
  } else {
    label.textContent = `${mappingLabel.name} (${mappingLabel.count})`;
  }
}

function downloadBlob(content, filename, type = "text/plain") {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  URL.revokeObjectURL(url);
}

async function copyText(value) {
  if (!value) {
    showToast(t("emptyCopy"));
    return;
  }
  try {
    await navigator.clipboard.writeText(value);
    showToast(t("copied"));
  } catch {
    showToast(t("clipboardDenied"));
  }
}

function runSanitizer() {
  if (!input.value.trim()) {
    showToast(t("enterCode"));
    input.focus();
    return;
  }

  if (!blacklistLoaded) {
    showToast(t("blacklistNotReady"));
    return;
  }

  let blacklist;
  try {
    blacklist = getActiveBlacklistMappings();
  } catch {
    showToast(t("invalidBlacklistRows"));
    return;
  }
  const sourceWithoutMappedValues = blacklist.reduce(
    (value, mapping) => value.replaceAll(mapping.source, ""),
    input.value
  );
  const collidingMapping = blacklist.find(
    (mapping) => sourceWithoutMappedValues.includes(mapping.replacement)
  );
  if (collidingMapping) {
    showToast(t("replacementCollision", { value: collidingMapping.replacement }));
    return;
  }

  const result = sanitizeCode(input.value, {
    ...getOptions(),
    blacklist
  });
  output.value = result.output;
  currentMappings = result.mappings;
  syncLines(output, $("#output-lines"));
  $("#finding-count").textContent = String(result.stats.replacements);
  $("#category-count").textContent = String(result.stats.categories);
  $("#result-summary").hidden = false;
  showToast(t("protectedCount", { count: result.stats.replacements }));
}

function loadCodeFile(file) {
  if (!file) return;
  if (file.size > 5 * 1024 * 1024) {
    showToast(t("maxFileSize"));
    return;
  }
  const reader = new FileReader();
  reader.onload = () => {
    input.value = String(reader.result);
    currentFilename = `sanitized-${file.name}`;
    syncLines(input, $("#input-lines"));
    showToast(t("fileLoaded", { name: file.name }));
  };
  reader.onerror = () => showToast(t("fileReadFailed"));
  reader.readAsText(file);
}

function setMode(mode) {
  const isSanitize = mode === "sanitize";
  $("#sanitize-view").hidden = !isSanitize;
  $("#restore-view").hidden = isSanitize;
  $$(".mode-button").forEach((button) => {
    button.classList.toggle("active", button.dataset.mode === mode);
    button.setAttribute("aria-selected", String(button.dataset.mode === mode));
  });
}

input.addEventListener("input", () => syncLines(input, $("#input-lines")));
input.addEventListener("scroll", () => syncLines(input, $("#input-lines")));
output.addEventListener("scroll", () => syncLines(output, $("#output-lines")));
$("#sanitize-button").addEventListener("click", runSanitizer);
$("#copy-output").addEventListener("click", () => copyText(output.value));
$("#copy-restored").addEventListener("click", () => copyText(restoreOutput.value));
$("#download-output").addEventListener("click", () => {
  if (!output.value) return showToast(t("noOutput"));
  downloadBlob(output.value, currentFilename);
});

$("#clear-input").addEventListener("click", () => {
  input.value = "";
  output.value = "";
  currentMappings = [];
  $("#result-summary").hidden = true;
  syncLines(input, $("#input-lines"));
  syncLines(output, $("#output-lines"));
});

$("#file-input").addEventListener("change", (event) => loadCodeFile(event.target.files[0]));
$$(".mode-button").forEach((button) =>
  button.addEventListener("click", () => setMode(button.dataset.mode))
);
$$(".language-button").forEach((button) =>
  button.addEventListener("click", () => applyLanguage(button.dataset.language))
);
$$("[data-option]").forEach((checkbox) => checkbox.addEventListener("change", updateToggleAllLabel));

$("#toggle-all").addEventListener("click", () => {
  const boxes = $$("[data-option]");
  const shouldCheck = boxes.some((box) => !box.checked);
  boxes.forEach((box) => {
    box.checked = shouldCheck;
  });
  updateToggleAllLabel();
});

$("#add-blacklist-row").addEventListener("click", () => {
  if (!blacklistLoaded) return showToast(t("blacklistNotReady"));
  const row = createBlacklistRow({}, false);
  blacklistList.append(row);
  updateBlacklistCount();
  updateBlacklistRowTranslations();
  row.querySelector(".mapping-source").focus();
});

$("#reload-blacklist").addEventListener("click", () => loadBlacklist(true));

$("#export-map").addEventListener("click", () => {
  if (!currentMappings.length) return showToast(t("noMapping"));
  const mapping = createMappingFile(currentMappings);
  downloadBlob(JSON.stringify(mapping, null, 2), "code-sanitize-mapping.json", "application/json");
  showToast(t("mappingDownloaded"));
});

$("#map-input").addEventListener("change", (event) => {
  const file = event.target.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = () => {
    try {
      const data = JSON.parse(String(reader.result));
      const acceptedFormats = new Set(["code-sanitize-mapping", "safe-coder-mapping"]);
      if (!acceptedFormats.has(data.format) || !Array.isArray(data.mappings)) {
        throw new Error("invalid");
      }
      loadedMappings = data.mappings;
      mappingLabel = { type: "file", name: file.name, count: loadedMappings.length };
      renderMappingLabel();
      showToast(t("mappingReady"));
    } catch {
      loadedMappings = [];
      mappingLabel = null;
      renderMappingLabel();
      showToast(t("invalidMapping"));
    }
  };
  reader.readAsText(file);
});

$("#use-session-map").addEventListener("click", () => {
  if (!currentMappings.length) return showToast(t("noSessionMapping"));
  loadedMappings = currentMappings;
  mappingLabel = { type: "session", count: loadedMappings.length };
  renderMappingLabel();
  showToast(t("sessionMappingSelected"));
});

$("#restore-button").addEventListener("click", () => {
  if (!restoreInput.value) return showToast(t("enterSanitizedText"));
  if (!loadedMappings.length) return showToast(t("selectMapping"));
  try {
    restoreOutput.value = restoreCode(restoreInput.value, loadedMappings);
    showToast(t("restored"));
  } catch {
    showToast(t("invalidMapping"));
  }
});

const inputCard = input.closest(".editor-card");
for (const eventName of ["dragenter", "dragover"]) {
  inputCard.addEventListener(eventName, (event) => {
    event.preventDefault();
    inputCard.classList.add("dragging");
  });
}
for (const eventName of ["dragleave", "drop"]) {
  inputCard.addEventListener(eventName, (event) => {
    event.preventDefault();
    inputCard.classList.remove("dragging");
  });
}
inputCard.addEventListener("drop", (event) => loadCodeFile(event.dataTransfer.files[0]));

applyLanguage(currentLanguage);
syncLines(input, $("#input-lines"));
syncLines(output, $("#output-lines"));
loadBlacklist();
