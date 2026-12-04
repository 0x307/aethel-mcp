//! The plugin folder agrees with itself and with the binary.
use serde_json::Value;

fn read(p: &str) -> Value {
    let path = format!("{}/{p}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}")))
        .unwrap()
}

#[test]
fn plugin_files_are_consistent() {
    let market = read("plugin/.claude-plugin/marketplace.json");
    let manifest = read("plugin/0x307/.claude-plugin/plugin.json");
    let mcp = read("plugin/0x307/.mcp.json");
    let entry = &market["plugins"][0];
    assert_eq!(
        entry["name"], manifest["name"],
        "entry and manifest names must match"
    );
    assert_eq!(entry["source"], "./0x307");
    // The server the plugin launches is this crate's npm package, pinned to
    // this crate's exact version.
    assert_eq!(mcp["mcpServers"]["0x307"]["command"], "npx");
    assert_eq!(
        mcp["mcpServers"]["0x307"]["args"],
        serde_json::json!([
            "-y",
            format!(
                "@0x307/{}@{}",
                env!("CARGO_PKG_NAME"),
                env!("CARGO_PKG_VERSION")
            )
        ])
    );
    assert_eq!(manifest["version"], env!("CARGO_PKG_VERSION"));
    let skill = std::fs::read_to_string(format!(
        "{}/plugin/0x307/skills/crate-tools/SKILL.md",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    assert!(
        skill.contains("development use; AI-reviewed, fuzzed, scanned; not a third-party audit")
    );
}
