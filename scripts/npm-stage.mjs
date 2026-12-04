#!/usr/bin/env node
// Stage a built release binary into its npm platform package.
// Usage: node scripts/npm-stage.mjs <binary-path> <platform>
//   platform: win32-x64 | darwin-arm64 | darwin-x64 | linux-x64
// Also copies the root LICENSE into the platform package and the main package.
// Staged files are gitignored; binaries are never committed.
import { copyFileSync, chmodSync, existsSync, mkdirSync, openSync, readSync, closeSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const MAGIC = {
  "win32-x64": [0x4d, 0x5a], // MZ
  "linux-x64": [0x7f, 0x45, 0x4c, 0x46], // ELF
  "darwin-arm64": [0xcf, 0xfa, 0xed, 0xfe], // Mach-O 64, little endian
  "darwin-x64": [0xcf, 0xfa, 0xed, 0xfe],
};

const [binary, platform] = process.argv.slice(2);
if (!binary || !platform || !(platform in MAGIC)) {
  console.error(`usage: node scripts/npm-stage.mjs <binary-path> <${Object.keys(MAGIC).join("|")}>`);
  process.exit(2);
}
if (!existsSync(binary) || !statSync(binary).isFile()) {
  console.error(`not a file: ${binary}`);
  process.exit(2);
}

const head = Buffer.alloc(4);
const fd = openSync(binary, "r");
readSync(fd, head, 0, 4, 0);
closeSync(fd);
const want = MAGIC[platform];
if (!want.every((b, i) => head[i] === b)) {
  console.error(`${binary} does not look like a ${platform} executable (header ${head.toString("hex")})`);
  process.exit(2);
}

const pkgDir = join(root, "npm", "platforms", platform);
const outDir = join(pkgDir, "bin");
mkdirSync(outDir, { recursive: true });
const out = join(outDir, platform.startsWith("win32") ? "aethel-mcp.exe" : "aethel-mcp");
copyFileSync(binary, out);
if (!platform.startsWith("win32")) chmodSync(out, 0o755);

const license = join(root, "LICENSE");
copyFileSync(license, join(pkgDir, "LICENSE"));
copyFileSync(license, join(root, "npm", "aethel-mcp", "LICENSE"));

console.log(`staged ${out} (${statSync(out).size} bytes)`);
