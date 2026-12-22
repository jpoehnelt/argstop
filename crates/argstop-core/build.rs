use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn find_recipes_dir() -> PathBuf {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".to_string());
    let workspace_rel = Path::new(&manifest_dir).join("../../recipes");
    if workspace_rel.is_dir() {
        return workspace_rel;
    }
    let cwd_rel = PathBuf::from("recipes");
    if cwd_rel.is_dir() {
        return cwd_rel;
    }
    panic!("unable to locate recipes/ directory from {manifest_dir}");
}

fn main() {
    let recipes_dir = find_recipes_dir();
    println!("cargo:rerun-if-changed={}", recipes_dir.display());

    let mut contracts: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    let entries = std::fs::read_dir(&recipes_dir)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", recipes_dir.display()));

    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("yaml") {
            continue;
        }
        println!("cargo:rerun-if-changed={}", path.display());
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));
        let parsed: serde_json::Value = serde_yaml_ng::from_str(&raw)
            .unwrap_or_else(|err| panic!("failed to parse {}: {err}", path.display()));
        let tool = parsed
            .get("tool")
            .and_then(serde_json::Value::as_str)
            .map(ToString::to_string)
            .unwrap_or_else(|| {
                path.file_stem()
                    .and_then(|s| s.to_str())
                    .expect("valid utf8 recipe stem")
                    .to_string()
            });
        contracts.insert(tool, parsed);
    }

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR set"));
    let out_path = out_dir.join("bundled_contracts.json");
    let serialized = serde_json::to_string(&contracts).expect("serialize bundled contracts");
    std::fs::write(&out_path, serialized)
        .unwrap_or_else(|err| panic!("failed to write {}: {err}", out_path.display()));
}
