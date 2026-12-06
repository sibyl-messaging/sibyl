// Adds Subresource Integrity hashes to the built index.html, read from the
// final files on disk, so the page refuses a script or style sheet that was
// changed after it was built.
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const dist = process.argv[2] ?? "dist";
const indexPath = join(dist, "index.html");
let html = readFileSync(indexPath, "utf8");
let count = 0;
html = html.replace(
  /<(script|link)\b([^>]*?)\s(src|href)="\/(assets\/[^"]+\.(?:js|css))"([^>]*)>/g,
  (tag, element, before, attribute, file, after) => {
    if (/\sintegrity=/.test(tag)) return tag;
    const digest = createHash("sha384").update(readFileSync(join(dist, file))).digest("base64");
    count += 1;
    return `<${element}${before} ${attribute}="/${file}" integrity="sha384-${digest}"${after}>`;
  }
);
if (count === 0) {
  throw new Error("No built scripts or style sheets found in index.html");
}
if (/<script(?![^>]*\ssrc=)[^>]*>/.test(html) || /<style\b/.test(html) || /\sstyle="/.test(html)) {
  throw new Error("index.html has inline script or style, which the page's CSP forbids");
}
writeFileSync(indexPath, html);
console.log(`Added integrity to ${count} file(s).`);
