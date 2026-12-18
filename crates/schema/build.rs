use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn find_schema() -> PathBuf {
    if let Ok(docs) = env::var("BLOCKIES_DOCS") {
        let candidate = Path::new(&docs).join("schema/blockies-0.schema.json");
        if candidate.exists() {
            return candidate;
        }
    }
    for candidate in [
        "../../docs/schema/blockies-0.schema.json",
        "../../../docs/schema/blockies-0.schema.json",
        "../docs/schema/blockies-0.schema.json",
        "docs/schema/blockies-0.schema.json",
    ] {
        let path = PathBuf::from(candidate);
        if path.exists() {
            return path;
        }
    }
    panic!("cannot locate docs/schema/blockies-0.schema.json (set BLOCKIES_DOCS)");
}

fn main() {
    let schema_path = find_schema();
    println!("cargo:rerun-if-changed={}", schema_path.display());
    println!("cargo:rerun-if-env-changed=BLOCKIES_DOCS");
    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR")).join("blockies-0.schema.json");
    fs::copy(&schema_path, &out)
        .unwrap_or_else(|e| panic!("copy {} to {}: {e}", schema_path.display(), out.display()));
}
