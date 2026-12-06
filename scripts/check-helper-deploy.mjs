// Checks the live borrowed-phone page against what this repository built.
//
//   node scripts/check-helper-deploy.mjs [url] [--attest]
//
// It downloads the page and every script and style sheet it loads, checks
// the security headers, checks each Subresource Integrity hash, and writes
// the files to a folder. With --attest it then asks GitHub whether each
// file's exact bytes have a build-provenance attestation from this
// repository's helper release workflow (needs the `gh` CLI). A file nobody
// attested means the page served is not one this repository built.
//
// Limit: a server that shows the attested page to the monitor and a
// different page to one chosen person is not caught by this check.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

const args = process.argv.slice(2);
const attest = args.includes("--attest");
const base = new URL(args.find((arg) => !arg.startsWith("--")) ?? "https://sibyl-helper.vercel.app/");
const repo = process.env.SIBYL_REPO ?? "sibyl-messaging/sibyl";
const workflow = `${repo}/.github/workflows/helper-release.yml`;

const REQUIRED_HEADERS = {
  "content-security-policy": [
    "default-src 'none'",
    "script-src 'self'",
    "style-src 'self'",
    "frame-ancestors 'none'",
    "base-uri 'none'"
  ],
  "cache-control": ["no-store"],
  "referrer-policy": ["no-referrer"],
  "x-content-type-options": ["nosniff"]
};

const problems = [];
const out = mkdtempSync(join(tmpdir(), "sibyl-helper-live-"));

async function fetchFile(path) {
  const url = new URL(path, base);
  if (url.origin !== base.origin) {
    problems.push(`${path} is loaded from another site (${url.origin})`);
    return null;
  }
  const response = await fetch(url, { redirect: "error", cache: "no-store" });
  if (!response.ok) {
    problems.push(`${url.pathname} answered ${response.status}`);
    return null;
  }
  const bytes = new Uint8Array(await response.arrayBuffer());
  const local = join(out, url.pathname === "/" ? "index.html" : url.pathname.slice(1));
  mkdirSync(dirname(local), { recursive: true });
  writeFileSync(local, bytes);
  return { url, response, bytes, local };
}

const page = await fetchFile("/");
if (!page) {
  console.error(problems.join("\n"));
  process.exit(1);
}
for (const [name, needles] of Object.entries(REQUIRED_HEADERS)) {
  const value = page.response.headers.get(name) ?? "";
  for (const needle of needles) {
    if (!value.includes(needle)) problems.push(`header ${name} lacks "${needle}" (got "${value}")`);
  }
}

const html = new TextDecoder().decode(page.bytes);
if (/<script(?![^>]*\ssrc=)[^>]*>/i.test(html) || /<style\b/i.test(html)) {
  problems.push("the page has inline script or style");
}
const files = [{ name: "index.html", local: page.local, bytes: page.bytes }];
const tags = [...html.matchAll(/<(script|link)\b[^>]*?\s(?:src|href)="([^"]+)"[^>]*>/gi)];
for (const [tag, element, path] of tags) {
  if (element.toLowerCase() === "link" && !/rel="stylesheet"/i.test(tag)) continue;
  const file = await fetchFile(path);
  if (!file) continue;
  const expected = /integrity="([^"]+)"/.exec(tag)?.[1];
  const actual = `sha384-${createHash("sha384").update(file.bytes).digest("base64")}`;
  if (expected !== actual) problems.push(`${path} does not match its integrity hash`);
  files.push({ name: path.slice(1), local: file.local, bytes: file.bytes });
}
if (files.length < 3) problems.push("expected the page, one script and one style sheet");

for (const file of files) {
  const digest = createHash("sha256").update(file.bytes).digest("hex");
  console.log(`${digest}  ${file.name}`);
  if (!attest) continue;
  try {
    execFileSync(
      "gh",
      ["attestation", "verify", file.local, "--repo", repo, "--signer-workflow", workflow],
      { stdio: "pipe" }
    );
  } catch (error) {
    const detail = String(error.stderr ?? error.message).trim().split("\n").pop();
    problems.push(`${file.name} has no attestation from ${workflow}: ${detail}`);
  }
}

if (problems.length > 0) {
  console.error(`\nThe live borrowed-phone page at ${base.href} failed:\n- ${problems.join("\n- ")}`);
  process.exit(1);
}
console.log(`\n${base.href} OK${attest ? ": every file was built and attested by this repository" : ""}.`);
