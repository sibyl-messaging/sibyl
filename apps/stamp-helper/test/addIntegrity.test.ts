import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const script = join(__dirname, "..", "scripts", "add-integrity.mjs");

function makeDist(html: string): string {
  const dist = mkdtempSync(join(tmpdir(), "stamp-helper-dist-"));
  mkdirSync(join(dist, "assets"));
  writeFileSync(join(dist, "assets", "helper-a.js"), "console.log('a');\n");
  writeFileSync(join(dist, "assets", "helper-b.css"), "body{margin:0}\n");
  writeFileSync(join(dist, "index.html"), html);
  return dist;
}

function sri(content: string): string {
  return `sha384-${createHash("sha384").update(content).digest("base64")}`;
}

describe("add-integrity", () => {
  it("pins the built script and style sheet to their exact bytes", () => {
    const dist = makeDist(
      '<script type="module" crossorigin src="/assets/helper-a.js"></script>\n<link rel="stylesheet" crossorigin href="/assets/helper-b.css">'
    );
    execFileSync(process.execPath, [script, dist]);
    const html = readFileSync(join(dist, "index.html"), "utf8");
    expect(html).toContain(`integrity="${sri("console.log('a');\n")}"`);
    expect(html).toContain(`integrity="${sri("body{margin:0}\n")}"`);
  });

  it("refuses a page with inline script or style", () => {
    for (const extra of ["<script>alert(1)</script>", "<style>p{}</style>", '<p style="color:red">x</p>']) {
      const dist = makeDist(`<script type="module" src="/assets/helper-a.js"></script>${extra}`);
      expect(() => execFileSync(process.execPath, [script, dist], { stdio: "pipe" })).toThrow();
    }
  });
});
