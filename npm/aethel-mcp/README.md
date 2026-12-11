# @0x307/aethel-mcp

A local MCP server that lets developers try the published 0x307 crates from inside Claude. This package is a small launcher plus a prebuilt binary for your platform (Windows x64 and Linux x64; macOS binaries are not published yet: build from source with `cargo install aethel-mcp`, and see https://github.com/0x307/aethel-mcp/issues if you can help test on macOS). The server makes no network requests, and keys live in memory only.

**development use; AI-reviewed, fuzzed, scanned; not a third-party audit**

Use it through the 0x307 Claude plugin, or run `npx -y @0x307/aethel-mcp@0.3.0` as a stdio MCP server. Source, tools and limitations: the repository README. To build from source instead: `cargo install aethel-mcp`.
