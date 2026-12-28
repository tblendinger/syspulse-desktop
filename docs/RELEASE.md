# Publicación de releases

Los instaladores de Windows se generan con Tauri: **NSIS** (`.exe`) y **MSI** (`.msi`), definidos en `src-tauri/tauri.conf.json` (`bundle.targets`). La versión de `Cargo.toml` (`workspace.package.version`) y la de `src-tauri/tauri.conf.json` deben coincidir; actualmente ambas son `0.1.2`.

## Requisitos locales (Windows)

- Toolchain de `rust-toolchain.toml` (Rust `1.100.1` MSVC), Build Tools + Windows SDK, WebView2 y Tauri CLI 2 (`cargo install tauri-cli --version "^2" --locked`).
- **MSI**: requiere la característica opcional **VBSCRIPT** de Windows habilitada. En esta máquina está operativa (`cscript` ejecuta VBScript y `vbscript.dll` está presente), por lo que se compilan ambos formatos. Si en otra máquina faltara:
  ```powershell
  dism /online /enable-feature /featurename:VBSCRIPT /all /norestart
  ```
  **NSIS no requiere VBSCRIPT**; si solo se puede generar NSIS, ejecutar `cargo tauri build --bundles nsis` (o quitar `"msi"` de `bundle.targets`).
- El instalador NSIS usa `installMode: "currentUser"`: instala por usuario, sin pedir UAC. `webviewInstallMode` queda en el valor por defecto de Tauri (`downloadBootstrapper`), que descarga WebView2 si falta.

## Release local

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --locked
cargo tauri build --bundles nsis,msi
```

Salidas (el nombre incluye versión y arquitectura):

- `target/release/bundle/nsis/SysPulse_<versión>_x64-setup.exe`
- `target/release/bundle/msi/SysPulse_<versión>_x64_en-US.msi`

Generar y verificar checksums manualmente:

```powershell
Get-ChildItem target\release\bundle -Recurse -Include *.exe,*.msi |
  ForEach-Object {
    $h = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    "$h  $($_.Name)" | Set-Content "$($_.FullName).sha256" -Encoding ascii
  }

# Verificación
Get-Content .\SysPulse_0.1.2_x64-setup.exe.sha256
(Get-FileHash .\SysPulse_0.1.2_x64-setup.exe -Algorithm SHA256).Hash.ToLowerInvariant()
```

Ambos valores deben coincidir (el formato del `.sha256` es `hash  nombre`).

## GitHub Actions (`.github/workflows/release.yml`)

Disparadores:

- **Tag `v*`** (por ejemplo `v0.1.2`): ejecuta `fmt`, `clippy`, tests, `cargo tauri build --bundles nsis,msi`, genera `.sha256` por instalador, sube los artefactos y publica un GitHub Release con todos los archivos (`contents: write`).
- **`workflow_dispatch`** manual: misma compilación y artefactos, sin crear Release.

```powershell
git tag v0.1.2
git push origin v0.1.2
```

Los archivos quedan en el artefacto `syspulse-windows-installers` y, en tags, adjuntos al Release.

## Verificación de SHA-256

Descargar el instalador y su `.sha256` y comparar:

```powershell
(Get-FileHash .\SysPulse_0.1.2_x64-setup.exe -Algorithm SHA256).Hash.ToLowerInvariant()
Get-Content .\SysPulse_0.1.2_x64-setup.exe.sha256
```

## Firma de código y SmartScreen

Sin certificado de firma de código, Windows SmartScreen mostrará **"Windows protegió su PC"** / **"editor desconocido"** al ejecutar el instalador; es esperado y no indica que el archivo esté dañado (el SHA-256 permite verificar integridad y origen). La firma es opcional y el workflow compila y publica igual si no hay secrets configurados:

- **Certificado Windows (Authenticode)**: configurar los secrets `WIN_CERT_PFX_BASE64` (`.pfx` en Base64) y `WIN_CERT_PASSWORD`. El workflow importa el certificado a `Cert:\CurrentUser\My` y pasa `certificateThumbprint` a Tauri para firmar NSIS/MSI con `signtool`.
- **Firma de artefactos/updater de Tauri**: configurar `TAURI_SIGNING_PRIVATE_KEY` y, si aplica, `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` (secrets del repositorio). Si no están definidos se eliminan del entorno antes del build para no romper la compilación.

Nota: con el certificado solo desaparece el aviso cuando el certificado es de una CA reconocida y acumula reputación; un certificado autofirmado seguirá mostrando advertencias.
