//! `--format json` stdout must hold exactly one JSON document, even when a
//! command opens the index and dgrep logs progress.

mod hermetic;

/// Opening the store needs LMDB, which the dev sandbox denies (see `ml` in Cargo.toml).
#[cfg(feature = "ml")]
#[test]
fn report_json_with_index_is_one_document() {
    let _iso = hermetic::isolate();
    let repo = tempfile::tempdir().unwrap();
    let repo = repo.path().canonicalize().unwrap();
    std::fs::write(repo.join("lib.rs"), "fn main() {}\n").unwrap();
    demongrep::VectorStore::new(&demongrep::paths::local_db_path(&repo), 384).unwrap();

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_fila"))
        .args(["report", "--format", "json"])
        .arg(&repo)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));

    let stdout = String::from_utf8(output.stdout).unwrap();
    let doc: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|err| panic!("stdout is not one JSON document ({err}):\n{stdout}"));
    assert!(!doc["index"].is_null(), "report should include index stats: {doc}");
}

/// A first index embeds and inserts chunks, which logs from paths the store-open test never reaches.
/// Downloads the default model (~24 MB) into the hermetic cache.
#[cfg(feature = "ml")]
#[test]
fn first_index_json_is_one_document() {
    let _iso = hermetic::isolate();
    let repo = tempfile::tempdir().unwrap();
    let repo = repo.path().canonicalize().unwrap();
    std::fs::write(repo.join("lib.rs"), "fn hello() {}\n").unwrap();

    let fila = || std::process::Command::new(env!("CARGO_BIN_EXE_fila"));
    assert!(fila().args(["model", "download"]).status().unwrap().success());

    let output = fila().args(["index", "--format", "json"]).arg(&repo).output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));

    let stdout = String::from_utf8(output.stdout).unwrap();
    let doc: serde_json::Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|err| panic!("stdout is not one JSON document ({err}):\n{stdout}"));
    assert_eq!(doc["files_indexed"], 1, "{doc}");
}
