import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { createMappingFile, restoreCode, sanitizeCode } from "../sanitizer.js";

const blacklistDocument = JSON.parse(
  readFileSync(new URL("../blacklist.json", import.meta.url), "utf8")
);

test("sanitizes common sensitive values and restores the exact source", () => {
  const source = `// internal production endpoint
const apiToken = "super-secret-value";
const endpoint = "http://10.20.30.40:8080/api";
const email = "dev@example.com";
const home = "/home/alireza/company/project";
`;

  const result = sanitizeCode(source);

  assert.doesNotMatch(result.output, /super-secret-value/);
  assert.doesNotMatch(result.output, /10\.20\.30\.40/);
  assert.doesNotMatch(result.output, /dev@example\.com/);
  assert.doesNotMatch(result.output, /alireza/);
  assert.match(result.output, /__SAFE_/);
  assert.equal(restoreCode(result.output, result.mappings), source);
});

test("renames repeated identifiers consistently while preserving properties", () => {
  const source = `function calculatePayroll(employeeRecords) {
  return employeeRecords.map(item => item.privateSalary);
}`;
  const result = sanitizeCode(source, {
    identifiers: true,
    secrets: false,
    networks: false,
    urls: false,
    personal: false,
    comments: false
  });

  assert.doesNotMatch(result.output, /calculatePayroll/);
  assert.doesNotMatch(result.output, /employeeRecords/);
  assert.match(result.output, /\.map/);
  assert.match(result.output, /\.privateSalary/);
  assert.equal(restoreCode(result.output, result.mappings), source);
});

test("only masks private IPv4 addresses", () => {
  const source = "private=192.168.1.22 public=8.8.8.8 loopback=127.0.0.1";
  const result = sanitizeCode(source, {
    identifiers: false,
    comments: false,
    secrets: false,
    urls: false,
    personal: false
  });

  assert.doesNotMatch(result.output, /192\.168\.1\.22/);
  assert.doesNotMatch(result.output, /127\.0\.0\.1/);
  assert.match(result.output, /8\.8\.8\.8/);
});

test("other protections remain active when identifier renaming is disabled", () => {
  const source = `const endpointName = "gitlab.amir.net";
const internalIp = "192.168.10.25";
const apiToken = "company-secret-token";`;
  const result = sanitizeCode(source, {
    identifiers: false,
    comments: false,
    urls: true
  });

  assert.match(result.output, /endpointName/);
  assert.match(result.output, /internalIp/);
  assert.doesNotMatch(result.output, /gitlab\.amir\.net/);
  assert.doesNotMatch(result.output, /192\.168\.10\.25/);
  assert.doesNotMatch(result.output, /company-secret-token/);
  assert.match(result.output, /__SAFE_DOMAIN_001__/);
  assert.equal(restoreCode(result.output, result.mappings), source);
});

test("masks a bare domain as one value before renaming identifiers", () => {
  const source = "gitlab.amir.net";
  const result = sanitizeCode(source, { urls: true });

  assert.equal(result.output, "__SAFE_DOMAIN_001__");
  assert.deepEqual(result.mappings, [
    {
      placeholder: "__SAFE_DOMAIN_001__",
      original: "gitlab.amir.net",
      type: "domain"
    }
  ]);
});

test("detects camelCase and quoted secret keys without identifier renaming", () => {
  const source = `const apiToken = "first-company-secret";
const config = { "clientSecret": "second-company-secret" };`;
  const result = sanitizeCode(source, {
    identifiers: false,
    comments: false,
    networks: false,
    urls: false,
    personal: false
  });

  assert.match(result.output, /apiToken/);
  assert.match(result.output, /clientSecret/);
  assert.doesNotMatch(result.output, /first-company-secret/);
  assert.doesNotMatch(result.output, /second-company-secret/);
  assert.equal(restoreCode(result.output, result.mappings), source);
});

test("keeps a protocol URL as one URL mapping", () => {
  const source = "https://gitlab.amir.net/company/repository";
  const result = sanitizeCode(source, { identifiers: false, urls: true });

  assert.equal(result.output, "__SAFE_URL_001__");
  assert.equal(result.mappings.length, 1);
  assert.equal(result.mappings[0].type, "url");
  assert.equal(restoreCode(result.output, result.mappings), source);
});

test("mapping file has a versioned envelope", () => {
  const file = createMappingFile([
    { placeholder: "__SAFE_EMAIL_001__", original: "a@b.com", type: "email" }
  ]);

  assert.equal(file.format, "code-sanitize-mapping");
  assert.equal(file.version, 1);
  assert.equal(file.mappings.length, 1);
});

test("strict string mode is reversible", () => {
  const source = `const departmentName = "Acme Mergers Team";`;
  const result = sanitizeCode(source, {
    secrets: false,
    networks: false,
    urls: false,
    personal: false,
    comments: false,
    strings: true
  });

  assert.doesNotMatch(result.output, /Acme Mergers Team/);
  assert.equal(restoreCode(result.output, result.mappings), source);
});

test("does not rename identifiers or addresses by default", () => {
  const source = `const internalProjectName = "gitlab.amir.net";
const apiToken = "still-protected-secret";`;
  const result = sanitizeCode(source, { comments: false });

  assert.match(result.output, /internalProjectName/);
  assert.match(result.output, /gitlab\.amir\.net/);
  assert.match(result.output, /apiToken/);
  assert.doesNotMatch(result.output, /still-protected-secret/);
  assert.equal(restoreCode(result.output, result.mappings), source);
});

test("always maps blacklist entries independently of optional rules", () => {
  const source = "Acme Platform calls Acme and customer-secret-name.";
  const result = sanitizeCode(source, {
    secrets: false,
    networks: false,
    urls: false,
    personal: false,
    comments: false,
    identifiers: false,
    strings: false,
    blacklist: ["Acme", "Acme Platform", "customer-secret-name", "", "Acme"]
  });

  assert.equal(
    result.output,
    "__SAFE_BLACKLIST_001__ calls __SAFE_BLACKLIST_002__ and __SAFE_BLACKLIST_003__."
  );
  assert.equal(result.mappings.length, 3);
  assert.equal(restoreCode(result.output, result.mappings), source);
});

test("uses custom blacklist replacement values and restores them", () => {
  const source = "Connect gitlab.amir.net to Acme Platform.";
  const result = sanitizeCode(source, {
    secrets: false,
    networks: false,
    urls: true,
    personal: false,
    comments: false,
    identifiers: false,
    strings: false,
    blacklist: [
      { source: "gitlab.amir.net", replacement: "git.example.test" },
      { source: "Acme Platform", replacement: "Company A" }
    ]
  });

  assert.equal(result.output, "Connect git.example.test to Company A.");
  assert.deepEqual(
    result.mappings.filter((mapping) => mapping.type === "blacklist"),
    [
      {
        placeholder: "git.example.test",
        original: "gitlab.amir.net",
        type: "blacklist",
        custom: true
      },
      {
        placeholder: "Company A",
        original: "Acme Platform",
        type: "blacklist",
        custom: true
      }
    ]
  );
  assert.equal(restoreCode(result.output, result.mappings), source);
});

test("applies the longest custom mapping source first", () => {
  const result = sanitizeCode("Acme Platform and Acme", {
    secrets: false,
    networks: false,
    urls: false,
    personal: false,
    comments: false,
    identifiers: false,
    strings: false,
    blacklist: [
      { source: "Acme", replacement: "Company" },
      { source: "Acme Platform", replacement: "Platform X" }
    ]
  });

  assert.equal(result.output, "Platform X and Company");
});

test("restores custom mappings nested inside protected comments", () => {
  const source = `const host = "gitlab.amir.net"; // Acme Platform`;
  const result = sanitizeCode(source, {
    urls: true,
    blacklist: [
      { source: "gitlab.amir.net", replacement: "git.example.test" },
      { source: "Acme Platform", replacement: "Company A" }
    ]
  });

  assert.equal(result.output, `const host = "git.example.test"; //__SAFE_COMMENT_001__`);
  assert.equal(restoreCode(result.output, result.mappings), source);
});

test("applies mappings loaded from blacklist.json exactly", () => {
  const source = blacklistDocument.mappings
    .map((mapping) => mapping.source)
    .join(" | ");
  const expected = blacklistDocument.mappings
    .map((mapping) => mapping.replacement)
    .join(" | ");
  const result = sanitizeCode(source, {
    secrets: false,
    networks: false,
    urls: false,
    personal: false,
    comments: false,
    identifiers: false,
    strings: false,
    blacklist: blacklistDocument.mappings
  });

  assert.equal(result.output, expected);
  assert.equal(restoreCode(result.output, result.mappings), source);
});
