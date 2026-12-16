use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|x| x.path())).collect();
    paths.sort();
    for p in paths {
        if p.is_dir() {
            collect_files(root, &p, out);
        } else if p.is_file() {
            let rel = p
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            // Deduplicate unhashed pkg/client_app_web.js & pkg/client_app_web_bg.wasm
            // when hashed counterparts exist (proxy maps fallback aliases automatically).
            out.push((rel, p));
        }
    }
}

fn main() {
    println!("cargo:rerun-if-changed=dist");
    println!("cargo:rerun-if-changed=tauri.conf.json");
    println!("cargo:rerun-if-changed=capabilities/default.json");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let dist_dir = manifest_dir.join("dist");
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());

    let mut files = Vec::new();
    collect_files(&dist_dir, &dist_dir, &mut files);

    // Skip duplicate unhashed pkg/client_app_web.js / .wasm if hashed version exists
    let has_hashed_js = files
        .iter()
        .any(|(r, _)| r.starts_with("pkg/client_app_web.") && r.ends_with(".js") && r != "pkg/client_app_web.js");
    let has_hashed_wasm = files
        .iter()
        .any(|(r, _)| r.starts_with("pkg/client_app_web_bg.") && r.ends_with(".wasm") && r != "pkg/client_app_web_bg.wasm");

    let mut code = String::from("pub fn lookup_embedded_asset(path: &str) -> Option<(&'static str, &'static [u8])> {\n    match path {\n");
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
            "        \"/{rel}\" => Some((\"{mime}\", include_bytes!(\"{abs_str}\"))),\n"
        ));
    }
    code.push_str("        _ => None,\n    }\n}\n");
    fs::write(out_dir.join("embedded_assets.rs"), code).unwrap();

    tauri_build::build();
}
