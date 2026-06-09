const RESERVED_WORDS = new Set(
  `
  abstract arguments as async await base bool boolean break byte case catch char
  checked class const continue debugger decimal default delegate delete do double
  dynamic else enum eval event explicit export extends extern false final finally
  fixed float for foreach from function get global goto if implements import in
  instanceof int interface internal is lambda let lock long module namespace native
  new null object of operator out override package params private protected public
  readonly ref require return sbyte sealed set short sizeof static string struct
  super switch synchronized this throw throws transient true try typeof uint ulong
  unchecked undefined union unsafe ushort using var virtual void volatile while with
  yield and assert def del elif except exec global lambda nonlocal not or pass print
  raise self None True False match type alias defer go map range select chan fallthrough
  fn impl mut pub crate mod move ref trait where dyn use loop match some None Ok Err
  console window document JSON Math Date Array Object String Number Boolean Promise
  Error RegExp Set Map WeakSet WeakMap Symbol BigInt Intl fetch localStorage sessionStorage
  process Buffer module exports __dirname __filename require printf malloc free stdin
  stdout stderr main argc argv len str dict tuple list open super property staticmethod
  classmethod Exception ValueError TypeError print input id min max sum any all zip
  enumerate filter reduce
  `.trim().split(/\s+/)
);

const TYPE_LABELS = {
  blacklist: "BLACKLIST",
  secret: "SECRET",
  url: "URL",
  domain: "DOMAIN",
  ip: "PRIVATE_IP",
  ipv6: "PRIVATE_IPV6",
  mac: "MAC",
  hostname: "HOST",
  email: "EMAIL",
  path: "PATH",
  comment: "COMMENT",
  string: "STRING",
  identifier: "IDENTIFIER",
  class: "CLASS",
  constant: "CONSTANT"
};

const COMMON_TLDS = new Set(
  `
  aero app ai biz cloud co com dev edu gov info io ir me mil mobi name net
  online org pro site store tech tel travel tv xyz
  `.trim().split(/\s+/)
);

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function cloneRegex(regex) {
  return new RegExp(regex.source, regex.flags.includes("g") ? regex.flags : `${regex.flags}g`);
}

function addRegexMatches(text, regex, type, matches, filter = () => true, group = 0) {
  const runner = cloneRegex(regex);
  let match;
  while ((match = runner.exec(text)) !== null) {
    const value = match[group];
    if (!value || !filter(value, match)) {
      if (match[0].length === 0) runner.lastIndex += 1;
      continue;
    }
    const offset = group === 0 ? 0 : match[0].lastIndexOf(value);
    matches.push({
      start: match.index + offset,
      end: match.index + offset + value.length,
      value,
      type
    });
    if (match[0].length === 0) runner.lastIndex += 1;
  }
}

function isPrivateIpv4(value) {
  const parts = value.split(".").map(Number);
  if (parts.length !== 4 || parts.some((part) => part < 0 || part > 255)) return false;
  const [a, b] = parts;
  return (
    a === 10 ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127) ||
    a === 0
  );
}

function isLikelyDomain(value) {
  const labels = value.toLowerCase().split(".");
  const tld = labels.at(-1);
  return labels.length >= 2 && (tld.length === 2 || COMMON_TLDS.has(tld));
}

function normalizeBlacklistMappings(entries) {
  const seenSources = new Set();
  return (Array.isArray(entries) ? entries : [])
    .map((entry) => {
      if (typeof entry === "string") {
        return { source: entry.trim(), replacement: "" };
      }
      if (!entry || typeof entry !== "object") return null;
      return {
        source: String(entry.source ?? entry.original ?? entry.value ?? "").trim(),
        replacement: String(entry.replacement ?? entry.target ?? entry.mapTo ?? "").trim()
      };
    })
    .filter((entry) => {
      if (!entry?.source || seenSources.has(entry.source)) return false;
      seenSources.add(entry.source);
      return true;
    })
    .sort((a, b) => b.source.length - a.source.length);
}

function collectBlacklistMatches(text, entries) {
  const matches = [];
  for (const entry of normalizeBlacklistMappings(entries)) {
    let start = 0;
    while ((start = text.indexOf(entry.source, start)) !== -1) {
      matches.push({
        start,
        end: start + entry.source.length,
        value: entry.source,
        replacement: entry.replacement
      });
      start += entry.source.length;
    }
  }
  return matches;
}

function protectBlacklistMappings(text, entries, counters) {
  const selected = selectNonOverlapping(collectBlacklistMatches(text, entries));
  const protectedValues = new Map();
  let output = "";
  let cursor = 0;

  for (const match of selected) {
    output += text.slice(cursor, match.start);
    let protectedValue = protectedValues.get(match.value);
    if (!protectedValue) {
      protectedValue = {
        token: makePlaceholder("blacklist", counters, text),
        original: match.value,
        replacement: match.replacement
      };
      protectedValues.set(match.value, protectedValue);
    }
    output += protectedValue.token;
    cursor = match.end;
  }
  output += text.slice(cursor);

  return { output, protectedValues: [...protectedValues.values()] };
}

function materializeBlacklistMappings(text, protectedValues, mappings) {
  let output = text;
  for (const item of protectedValues) {
    const replacement = item.replacement || item.token;
    output = output.replace(new RegExp(escapeRegExp(item.token), "g"), () => replacement);
    for (const mapping of mappings) {
      mapping.original = mapping.original.replace(
        new RegExp(escapeRegExp(item.token), "g"),
        () => item.original
      );
    }
    mappings.push({
      placeholder: replacement,
      original: item.original,
      type: "blacklist",
      custom: Boolean(item.replacement)
    });
  }
  return output;
}

function collectSensitiveMatches(text, options) {
  const matches = [];

  if (options.secrets) {
    addRegexMatches(
      text,
      /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g,
      "secret",
      matches
    );
    addRegexMatches(text, /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, "secret", matches);
    addRegexMatches(text, /\bAKIA[0-9A-Z]{16}\b/g, "secret", matches);
    addRegexMatches(text, /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g, "secret", matches);
    addRegexMatches(text, /\b(?:sk|pk)-(?:live|test)-[A-Za-z0-9_-]{12,}\b/gi, "secret", matches);
    addRegexMatches(
      text,
      /["']?\b(?:api[_-]?(?:key|token)|access[_-]?token|refresh[_-]?token|secret|token|password|passwd|pwd|client[_-]?secret|auth[_-]?token)\b["']?\s*[:=]\s*["'`](?!__SAFE_)([^"'`\s,;}{]{4,})["'`]/gi,
      "secret",
      matches,
      () => true,
      1
    );
    addRegexMatches(
      text,
      /["']?\b(?:api[_-]?(?:key|token)|access[_-]?token|refresh[_-]?token|secret|token|password|passwd|pwd|client[_-]?secret|auth[_-]?token)\b["']?\s*[:=]\s*(?!["'`])([^\s,;}{]{4,})/gi,
      "secret",
      matches,
      () => true,
      1
    );
  }

  if (options.urls) {
    addRegexMatches(
      text,
      /\b(?:https?|wss?|ftp|sftp|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^\s"'`<>{}\])]+/gi,
      "url",
      matches
    );
    addRegexMatches(
      text,
      /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\b/gi,
      "domain",
      matches,
      isLikelyDomain
    );
  }

  if (options.networks) {
    addRegexMatches(
      text,
      /\b(?:\d{1,3}\.){3}\d{1,3}\b/g,
      "ip",
      matches,
      isPrivateIpv4
    );
    addRegexMatches(text, /\b(?:fc|fd|fe8|fe9|fea|feb)[0-9a-f:]{2,}\b|::1\b/gi, "ipv6", matches);
    addRegexMatches(text, /\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b/gi, "mac", matches);
    addRegexMatches(
      text,
      /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:local|internal|corp|lan|home|intranet)\b/gi,
      "hostname",
      matches
    );
    addRegexMatches(text, /\blocalhost\b/gi, "hostname", matches);
  }

  if (options.personal) {
    addRegexMatches(text, /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi, "email", matches);
    addRegexMatches(
      text,
      /(?:\/(?:Users|home)\/[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._@+-]+)+)|(?:[A-Za-z]:\\Users\\[^\\\s"'`]+(?:\\[^\\\s"'`]+)+)/g,
      "path",
      matches
    );
  }

  return matches;
}

function selectNonOverlapping(matches) {
  const sorted = [...matches].sort((a, b) => a.start - b.start || b.end - a.end);
  const selected = [];
  let coveredUntil = -1;
  for (const match of sorted) {
    if (match.start < coveredUntil) continue;
    selected.push(match);
    coveredUntil = match.end;
  }
  return selected;
}

function makePlaceholder(type, counters, text) {
  const label = TYPE_LABELS[type] || "VALUE";
  counters[label] = (counters[label] || 0) + 1;
  let placeholder;
  do {
    placeholder = `__SAFE_${label}_${String(counters[label]).padStart(3, "0")}__`;
    if (text.includes(placeholder)) counters[label] += 1;
  } while (text.includes(placeholder));
  return placeholder;
}

function replaceRanges(text, matches, mappings, counters) {
  let output = "";
  let cursor = 0;
  const knownValues = new Map(mappings.map((item) => [`${item.type}\0${item.original}`, item.placeholder]));

  for (const match of selectNonOverlapping(matches)) {
    output += text.slice(cursor, match.start);
    const key = `${match.type}\0${match.value}`;
    let placeholder = knownValues.get(key);
    if (!placeholder) {
      placeholder = makePlaceholder(match.type, counters, text);
      knownValues.set(key, placeholder);
      mappings.push({ placeholder, original: match.value, type: match.type });
    }
    output += placeholder;
    cursor = match.end;
  }
  output += text.slice(cursor);
  return output;
}

function transformCommentsAndStrings(text, options, mappings, counters) {
  const ranges = [];
  let i = 0;

  while (i < text.length) {
    const char = text[i];
    const next = text[i + 1];

    if (char === "/" && next === "/") {
      const end = text.indexOf("\n", i + 2);
      const contentEnd = end === -1 ? text.length : end;
      if (options.comments && contentEnd > i + 2) {
        ranges.push({ start: i + 2, end: contentEnd, value: text.slice(i + 2, contentEnd), type: "comment" });
      }
      i = contentEnd;
      continue;
    }

    if (char === "/" && next === "*") {
      const closing = text.indexOf("*/", i + 2);
      const contentEnd = closing === -1 ? text.length : closing;
      if (options.comments && contentEnd > i + 2) {
        ranges.push({ start: i + 2, end: contentEnd, value: text.slice(i + 2, contentEnd), type: "comment" });
      }
      i = closing === -1 ? text.length : closing + 2;
      continue;
    }

    if (char === "#") {
      const before = i === 0 ? "\n" : text[i - 1];
      if (before === "\n" || /\s/.test(before)) {
        const end = text.indexOf("\n", i + 1);
        const contentEnd = end === -1 ? text.length : end;
        if (options.comments && contentEnd > i + 1) {
          ranges.push({ start: i + 1, end: contentEnd, value: text.slice(i + 1, contentEnd), type: "comment" });
        }
        i = contentEnd;
        continue;
      }
    }

    if (char === '"' || char === "'" || char === "`") {
      const quote = char;
      let end = i + 1;
      while (end < text.length) {
        if (text[end] === "\\") {
          end += 2;
          continue;
        }
        if (text[end] === quote) break;
        end += 1;
      }
      if (options.strings && end > i + 1) {
        const value = text.slice(i + 1, end);
        if (value && !/^__SAFE_[A-Z0-9_]+__$/.test(value)) {
          ranges.push({ start: i + 1, end, value, type: "string" });
        }
      }
      i = Math.min(end + 1, text.length);
      continue;
    }

    i += 1;
  }

  return replaceRanges(text, ranges, mappings, counters);
}

function identifierType(value) {
  if (/^[A-Z][A-Z0-9_]+$/.test(value)) return "constant";
  if (/^[A-Z]/.test(value)) return "class";
  return "identifier";
}

function renameIdentifiers(text, mappings, counters) {
  const identifierRegex = /\b[A-Za-z_$][A-Za-z0-9_$]*\b/g;
  const ranges = [];
  let match;

  while ((match = identifierRegex.exec(text)) !== null) {
    const value = match[0];
    if (
      value.length < 3 ||
      RESERVED_WORDS.has(value) ||
      /^__SAFE_[A-Z0-9_]+__$/.test(value) ||
      /^SAFE_[A-Z0-9_]+$/.test(value)
    ) {
      continue;
    }

    const before = text.slice(0, match.index).match(/\S\s*$/)?.[0]?.trim() || "";
    const after = text.slice(match.index + value.length).match(/^\s*\S/)?.[0]?.trim() || "";
    if (before === "." || before === "/" || after === ":" || after === "=" && /^https?$/.test(value)) continue;

    ranges.push({
      start: match.index,
      end: match.index + value.length,
      value,
      type: identifierType(value)
    });
  }

  return replaceRanges(text, ranges, mappings, counters);
}

export const DEFAULT_OPTIONS = Object.freeze({
  secrets: true,
  networks: true,
  urls: false,
  personal: true,
  comments: true,
  identifiers: false,
  strings: false,
  blacklist: []
});

export function sanitizeCode(source, suppliedOptions = {}) {
  const text = String(source ?? "");
  const options = { ...DEFAULT_OPTIONS, ...suppliedOptions };
  const mappings = [];
  const counters = {};

  const protectedBlacklist = protectBlacklistMappings(text, options.blacklist, counters);
  let output = protectedBlacklist.output;
  const sensitiveMatches = collectSensitiveMatches(output, options);
  output = replaceRanges(output, sensitiveMatches, mappings, counters);
  output = transformCommentsAndStrings(output, options, mappings, counters);
  if (options.identifiers) output = renameIdentifiers(output, mappings, counters);
  output = materializeBlacklistMappings(output, protectedBlacklist.protectedValues, mappings);

  const categories = [...new Set(mappings.map((item) => item.type))];
  return {
    output,
    mappings,
    stats: {
      replacements: mappings.length,
      categories: categories.length,
      categoryNames: categories
    }
  };
}

export function restoreCode(source, mappingData) {
  const mappings = Array.isArray(mappingData) ? mappingData : mappingData?.mappings;
  if (!Array.isArray(mappings)) {
    throw new TypeError("Invalid mapping file.");
  }

  let output = String(source ?? "");
  for (const item of [...mappings].reverse()) {
    if (
      !item ||
      typeof item.placeholder !== "string" ||
      typeof item.original !== "string" ||
      item.placeholder.length === 0 ||
      (!item.placeholder.startsWith("__SAFE_") && item.type !== "blacklist")
    ) {
      continue;
    }
    output = output.replace(new RegExp(escapeRegExp(item.placeholder), "g"), () => item.original);
  }
  return output;
}

export function createMappingFile(mappings) {
  return {
    format: "code-sanitize-mapping",
    version: 1,
    createdAt: new Date().toISOString(),
    warning: "CONFIDENTIAL: this file contains original sensitive values.",
    mappings
  };
}
