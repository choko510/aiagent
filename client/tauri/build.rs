use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    println!("cargo:rerun-if-changed={}", dir.display());
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|x| x.path())).collect();
    paths.sort();
    for p in paths {
        if p.is_dir() {
            collect_files(root, &p, out);
        } else if p.is_file() {
            println!("cargo:rerun-if-changed={}", p.display());
            let rel = p
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, p));
        }
    }
}

fn main() {
    println!("cargo:rerun-if-changed=dist");
    println!("cargo:rerun-if-changed=tauri.conf.json");
    println!("cargo:rerun-if-changed=capabilities/default.json");
    println!("cargo:rerun-if-env-changed=AIAGENT_TAURI_ALLOW_EMPTY_DIST");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let dist_dir = manifest_dir.join("dist");
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let allow_empty = env::var("AIAGENT_TAURI_ALLOW_EMPTY_DIST").ok().as_deref() == Some("1");

    if !allow_empty && !dist_dir.join("index.html").is_file() {
        panic!(
            "Missing Web/WASM bundle at {}. Run `client/scripts/build-web-wasm.sh --out-dir client/tauri/dist` before building aiagent-tauri (or set AIAGENT_TAURI_ALLOW_EMPTY_DIST=1 for lint/unit-test-only checks).",
            dist_dir.join("index.html").display()
        );
    }

    let mut files = Vec::new();
    collect_files(&dist_dir, &dist_dir, &mut files);

    // Skip duplicate unhashed pkg/client_app_web.js / .wasm if hashed version exists
    let has_hashed_js = files.iter().any(|(r, _)| {
        r.starts_with("pkg/client_app_web.") && r.ends_with(".js") && r != "pkg/client_app_web.js"
    });
    let has_hashed_wasm = files.iter().any(|(r, _)| {
        r.starts_with("pkg/client_app_web_bg.")
            && r.ends_with(".wasm")
            && r != "pkg/client_app_web_bg.wasm"
    });

    let mut code = String::from(
        "pub fn lookup_embedded_asset(path: &str) -> Option<(&'static str, &'static [u8])> {\n    match path {\n",
    );
    for (rel, abs) in &files {
        if has_hashed_js && rel == "pkg/client_app_web.js" {
            continue;
        }
        if has_hashed_wasm && rel == "pkg/client_app_web_bg.wasm" {
            continue;
        }
        let mime = if rel.ends_with(".html") {
            "text/html; charset=utf-8"
        } else if rel.ends_with(".css") {
            "text/css; charset=utf-8"
        } else if rel.ends_with(".js") || rel.ends_with(".mjs") {
            "application/javascript; charset=utf-8"
        } else if rel.ends_with(".wasm") {
            "application/wasm"
        } else if rel.ends_with(".json") {
            "application/json; charset=utf-8"
        } else if rel.ends_with(".svg") {
            "image/svg+xml"
        } else if rel.ends_with(".png") {
            "image/png"
        } else {
            "application/octet-stream"
        };
        let abs_str = abs.to_string_lossy().replace('\\', "/");
        code.push_str(&format!(
            "        {:?} => Some(({:?}, include_bytes!({:?}))),\n",
            format!("/{rel}"),
            mime,
            abs_str
        ));
    }
    code.push_str("        _ => None,\n    }\n}\n");
    fs::write(out_dir.join("embedded_assets.rs"), code).unwrap();

    tauri_build::build();
}
