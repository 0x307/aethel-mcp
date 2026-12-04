# Privacy

This covers the aethel-mcp server and the 0x307 Claude plugin that launches it.

- **The server collects no data.** It has no analytics, telemetry or crash reporting.
- **The server makes no network requests.** It talks only to the MCP client that started it, over standard input and output on your machine.
- **Keys stay in memory.** Identities and keys the tools create are held in the server's memory and are gone when it stops. Nothing is written to disk.
- **npm download.** The first time the plugin runs, npm downloads the package from the npm registry. That download is between your machine and npm, under npm's own terms; 0x307 receives nothing from it.
- **What your client sees.** Tool inputs and results pass through the MCP client you use (for example Claude). How that client handles them is covered by its own privacy policy. Tool results never contain private keys.

Questions: https://github.com/0x307/aethel-mcp/issues
