#!/usr/bin/env node
// Launcher for the aethel-mcp server. Plain Node, no dependencies.
// Finds the prebuilt binary in the matching platform package, runs it with
// stdio inherited (the server speaks MCP over stdio) and passes its exit code on.
"use strict";

const { spawn } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const PLATFORMS = {
  "win32-x64": "@0x307/aethel-mcp-win32-x64",
  "linux-x64": "@0x307/aethel-mcp-linux-x64",
};

// AETHEL_MCP_NPM_TEST_PLATFORM exists only so tests can show the refusal below
// on a supported machine. It changes which package is looked up, nothing else.
const key = process.env.AETHEL_MCP_NPM_TEST_PLATFORM || `${process.platform}-${process.arch}`;

function fail(message) {
  process.stderr.write(`aethel-mcp: ${message}\n`);
  process.exit(1);
}

// macOS binaries are not published yet (no macOS build machine). Say so plainly.
if (key.startsWith("darwin-")) {
  fail(
    "macOS binaries are not published yet. Build from source: install Rust 1.95 or newer and run: cargo install aethel-mcp. " +
      "Help wanted testing on macOS: https://github.com/0x307/aethel-mcp/issues"
  );
}

const pkg = PLATFORMS[key];
if (!pkg) {
  fail(
    `no prebuilt binary for ${key}. Supported: ${Object.keys(PLATFORMS).join(", ")}. ` +
      "To build from source, install Rust 1.95 or newer and run: cargo install aethel-mcp"
  );
}

let binary;
try {
  const dir = path.dirname(require.resolve(`${pkg}/package.json`));
  binary = path.join(dir, "bin", process.platform === "win32" ? "aethel-mcp.exe" : "aethel-mcp");
} catch (_) {
  fail(
    `the platform package ${pkg} for ${key} is not installed (npm skips optional dependencies when they fail to install, or when --omit=optional is set). ` +
      "Reinstall without --omit=optional, or build from source: cargo install aethel-mcp"
  );
}

if (!fs.existsSync(binary)) {
  fail(`${pkg} is installed but ${binary} is missing. Reinstall it, or build from source: cargo install aethel-mcp`);
}

if (process.platform !== "win32") {
  try {
    fs.chmodSync(binary, 0o755);
  } catch (_) {
    // A read-only install is fine if the bit is already set.
  }
}

const child = spawn(binary, process.argv.slice(2), { stdio: "inherit" });

child.on("error", (err) => fail(`could not start ${binary}: ${err.message}`));

for (const sig of ["SIGINT", "SIGTERM", "SIGHUP"]) {
  process.on(sig, () => child.kill(sig));
}

child.on("exit", (code, signal) => {
  if (signal) {
    process.removeAllListeners(signal);
    process.kill(process.pid, signal);
  } else {
    process.exit(code === null ? 1 : code);
  }
});
