#!/usr/bin/env node
// The crate version in Cargo.toml is the one source of truth. This checks that
// every npm package, every pinned optional dependency, the plugin manifest and
// the plugin's npx pin and lockfile agree with it, and that the launcher's platform table
// matches the platform packages. Exit 1 on any disagreement.
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p) => readFileSync(join(root, p), "utf8");
const json = (p) => JSON.parse(read(p));

const cargo = read("Cargo.toml").match(/^\[package\][^[]*?^version\s*=\s*"([^"]+)"/ms);
if (!cargo) {
  console.error("cannot read the crate version from Cargo.toml");
  process.exit(1);
}
const version = cargo[1];
const problems = [];
const expect = (what, got, want = version) => {
  if (got !== want) problems.push(`${what}: found ${JSON.stringify(got)}, expected ${JSON.stringify(want)}`);
};

const main = json("npm/aethel-mcp/package.json");
expect("npm/aethel-mcp version", main.version);
expect("npm/aethel-mcp name", main.name, "@0x307/aethel-mcp");

const dirs = readdirSync(join(root, "npm", "platforms")).sort();
const deps = main.optionalDependencies ?? {};
for (const d of dirs) {
  const pkg = json(`npm/platforms/${d}/package.json`);
  expect(`npm/platforms/${d} name`, pkg.name, `@0x307/aethel-mcp-${d}`);
  expect(`npm/platforms/${d} version`, pkg.version);
  expect(`optionalDependencies[${pkg.name}]`, deps[pkg.name]);
  const [os, cpu] = d.split("-");
  expect(`npm/platforms/${d} os`, JSON.stringify(pkg.os), JSON.stringify([os]));
  expect(`npm/platforms/${d} cpu`, JSON.stringify(pkg.cpu), JSON.stringify([cpu]));
}
for (const name of Object.keys(deps)) {
  if (!dirs.some((d) => `@0x307/aethel-mcp-${d}` === name)) problems.push(`optionalDependencies names ${name}, which has no folder`);
}

const launcher = read("npm/aethel-mcp/bin/aethel-mcp.js");
const inLauncher = [...launcher.matchAll(/"([a-z0-9]+-[a-z0-9]+)":\s*"(@0x307\/aethel-mcp-[a-z0-9-]+)"/g)];
expect("launcher platform table", inLauncher.map((m) => m[1]).sort().join(","), dirs.join(","));
for (const m of inLauncher) expect(`launcher maps ${m[1]}`, m[2], `@0x307/aethel-mcp-${m[1]}`);

const plugin = json("plugin/0x307/.claude-plugin/plugin.json");
expect("plugin.json version", plugin.version);
const mcp = json("plugin/0x307/.mcp.json");
const s = mcp.mcpServers?.["0x307"];
expect("plugin .mcp.json command", s?.command, "npx");
expect("plugin .mcp.json args", JSON.stringify(s?.args), JSON.stringify(["-y", `@0x307/aethel-mcp@${version}`]));

// The plugin's package.json and lockfile let the directory check what npx runs.
const pluginPkg = json("plugin/0x307/package.json");
expect("plugin package.json dependency", pluginPkg.dependencies?.["@0x307/aethel-mcp"]);
const lock = json("plugin/0x307/package-lock.json");
expect("plugin lockfile root dependency", lock.packages?.[""]?.dependencies?.["@0x307/aethel-mcp"]);
const locked = (name) => lock.packages?.[`node_modules/${name}`];
for (const name of [main.name, ...Object.keys(deps)]) {
  if (!locked(name)?.integrity) problems.push(`plugin lockfile has no integrity hash for ${name}`);
  expect(`plugin lockfile ${name}`, locked(name)?.version);
}

const server = json("server.json");
expect("server.json version", server.version);
expect("server.json name matches npm mcpName", server.name, main.mcpName);
expect("server.json npm identifier", server.packages?.[0]?.identifier, main.name);
expect("server.json npm version", server.packages?.[0]?.version);
if ((server.description ?? "").length > 100) problems.push("server.json description is over 100 characters");

if (problems.length) {
  console.error(`version check failed (crate version ${version}):`);
  for (const p of problems) console.error(`  ${p}`);
  process.exit(1);
}
console.log(`ok: every npm package, pin and the plugin agree on ${version}`);
