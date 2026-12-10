//! Validates all shipped example and E2E TOML configuration files against `seriesgate-core`.

use std::path::PathBuf;

use seriesgate_core::Config;

#[test]
fn validates_example_and_e2e_configs() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir.parent().unwrap().parent().unwrap();

    for rel in ["examples/seriesgate.toml", "tests/e2e/seriesgate.toml"] {
        let path = repo_root.join(rel);
        let raw = std::fs::read_to_string(&path).unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()));
        Config::from_toml_str(&raw).unwrap_or_else(|err| panic!("{} failed validation: {err}", path.display()));
    }
}
