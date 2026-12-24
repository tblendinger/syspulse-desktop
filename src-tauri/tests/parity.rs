use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use serde::Deserialize;
use sha2::{Digest, Sha256};

#[derive(Debug, Deserialize)]
struct Manifest {
    source: String,
    commit: String,
    tag: String,
    files: Vec<ManifestFile>,
}

#[derive(Debug, Deserialize)]
struct ManifestFile {
    path: String,
    sha256: String,
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("src-tauri debe tener un directorio padre")
        .to_path_buf()
}

/// Normaliza CRLF → LF para que el hash no dependa del `core.autocrlf` de
/// quien clone el repo (`.gitattributes` ya fuerza LF, esto lo hace explícito).
fn normalize_newlines(bytes: &[u8]) -> Vec<u8> {
    let mut normalized = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\r' && bytes.get(index + 1) == Some(&b'\n') {
            index += 1;
            continue;
        }
        normalized.push(bytes[index]);
        index += 1;
    }
    normalized
}

fn sha256_hex(bytes: &[u8]) -> String {
    let normalized = normalize_newlines(bytes);
    let digest = Sha256::digest(&normalized);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

#[test]
fn manifiesto_de_paridad_coincide_con_las_copias_de_v1() {
    let root = repo_root();
    let manifest_path = root.join("tests/parity/manifest.json");
    let manifest: Manifest =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();

    assert_eq!(manifest.source, "Proyecto_prueba");
    assert_eq!(manifest.commit, "36ffeb5f98f8845d89d6a05dcacb23bd4d2376c6");
    assert_eq!(manifest.tag, "v1.0.0");
    assert_eq!(manifest.files.len(), 12, "openapi.yaml + 11 fixtures");

    let mut fixtures = 0usize;
    let mut listed = BTreeSet::new();
    for file in &manifest.files {
        let bytes = fs::read(root.join(&file.path))
            .unwrap_or_else(|error| panic!("falta la copia {}: {error}", file.path));
        assert_eq!(
            sha256_hex(&bytes),
            file.sha256,
            "{} difiere de la copia registrada de v1",
            file.path
        );
        assert!(
            listed.insert(file.path.clone()),
            "ruta duplicada en el manifiesto"
        );
        if file.path.starts_with("tests/fixtures/") {
            fixtures += 1;
        }
    }
    assert_eq!(fixtures, 11);
    assert!(listed.contains("docs/openapi.yaml"));

    let fixture_dir = root.join("tests/fixtures");
    let on_disk: BTreeSet<String> = fs::read_dir(&fixture_dir)
        .unwrap()
        .map(|entry| {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            format!("tests/fixtures/{name}")
        })
        .collect();
    assert_eq!(on_disk.len(), 11, "no debe haber fixtures huérfanos");
    let expected_on_disk: BTreeSet<String> = listed
        .iter()
        .filter(|path| path.starts_with("tests/fixtures/"))
        .cloned()
        .collect();
    assert_eq!(on_disk, expected_on_disk);
}

#[test]
fn openapi_y_api_client_conservan_las_rutas_del_contrato() {
    let root = repo_root();
    let yaml = fs::read_to_string(root.join("docs/openapi.yaml")).unwrap();
    for route in [
        "/api/metrics",
        "/api/processes/{pid}/kill",
        "/api/security/status",
        "/api/security/reports",
        "/api/security/reports/{id}/json",
        "/api/security/reports/{id}/html",
        "/api/security/scan",
        "/api/security/cancel",
        "/api/security/baselines",
        "/api/security/baselines/{name}",
    ] {
        assert!(
            yaml.contains(route),
            "docs/openapi.yaml debe documentar {route}"
        );
    }

    let client = fs::read_to_string(root.join("ui/api-client.js")).unwrap();
    for route in [
        "/api/metrics",
        "/api/processes/",
        "/api/security/status",
        "/api/security/reports",
        "/api/security/scan",
        "/api/security/cancel",
        "/api/security/baselines",
    ] {
        assert!(client.contains(route), "api-client.js debe usar {route}");
    }
    assert!(
        client.contains("window?.syspulse?.api"),
        "api-client.js debe resolver el puente window.syspulse.api"
    );
}
