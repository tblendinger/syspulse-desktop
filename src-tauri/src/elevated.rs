//! Elevación UAC real del Hito 3.
//!
//! El proceso estándar escribe `job.json` en
//! `<data_dir>/elevated/<scanId>/`, lanza una copia elevada del ejecutable con
//! `--elevated-job <job> <out>` mediante `ShellExecuteExW("runas")` y espera
//! acotada a 180 s. El subproceso valida rutas e identidad de archivo, ejecuta
//! el trabajo headless con los colectores reales y escribe `out.json` de forma
//! atómica. Todo fallo (rechazo UAC, timeout, salida inválida, error) limpia el
//! directorio del trabajo y nunca deja datos parciales para mezclar.

use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use syspulse_diagnostics::elevated_job::{
    ELEVATED_JOB_TIMEOUT_MS, ELEVATED_JOB_VERSION, ElevatedJobRequest, ElevatedJobResult,
    ElevatedPayload, ElevationError, ElevationProvider, ejecutar_elevated_job_headless,
    parse_elevated_job, validate_elevated_job,
};
use syspulse_diagnostics::runner::CancelToken;
use syspulse_diagnostics::store_paths::is_valid_report_id;
use syspulse_diagnostics::util::iso_now_millis;
use syspulse_platform::{SystemCommandRunner, get_host_info};
use uuid::Uuid;

/// Subdirectorio dentro de los datos de la aplicación para trabajos elevados.
pub const ELEVATED_DIR_NAME: &str = "elevated";
/// Nombre del archivo de solicitud del subproceso elevado.
pub const JOB_FILE_NAME: &str = "job.json";
/// Nombre del archivo de salida del subproceso elevado.
pub const OUT_FILE_NAME: &str = "out.json";

const MAX_JOB_BYTES: u64 = 1024 * 1024;
const MAX_OUT_BYTES: u64 = 64 * 1024 * 1024;
const CANCEL_POLL_INTERVAL_MS: u32 = 50;
#[cfg(windows)]
const UAC_CANCELLED: u32 = 1223;

/// Detecta exactamente `--elevated-job <job> <out>` entre los argumentos del
/// proceso (sin incluir el nombre del ejecutable). Cualquier otra forma deja
/// el arranque normal de Tauri.
pub fn parse_elevated_job_args<I>(args: I) -> Option<(PathBuf, PathBuf)>
where
    I: IntoIterator<Item = OsString>,
{
    let args: Vec<OsString> = args.into_iter().collect();
    if args.len() != 3 || args[0] != "--elevated-job" {
        return None;
    }
    if args[1].is_empty() || args[2].is_empty() {
        return None;
    }
    Some((PathBuf::from(&args[1]), PathBuf::from(&args[2])))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(windows)]
struct FileIdentity {
    volume_serial: u32,
    file_index: u64,
}

#[cfg(windows)]
#[derive(Debug, Clone, Copy)]
struct HandleInfo {
    attributes: u32,
    volume_serial: u32,
    file_index: u64,
}

#[cfg(windows)]
fn handle_info(file: &fs::File) -> io::Result<HandleInfo> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as _, &mut info) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(HandleInfo {
        attributes: info.dwFileAttributes,
        volume_serial: info.dwVolumeSerialNumber,
        file_index: ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64,
    })
}

#[cfg(windows)]
fn handle_identity(file: &fs::File) -> io::Result<FileIdentity> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    };
    let info = handle_info(file)?;
    if info.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "reparse point o symlink rechazado",
        ));
    }
    if info.attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "se esperaba un archivo regular",
        ));
    }
    if info.file_index == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "identidad de archivo inválida (file index 0)",
        ));
    }
    Ok(FileIdentity {
        volume_serial: info.volume_serial,
        file_index: info.file_index,
    })
}

#[cfg(windows)]
fn verify_directory_handle(path: &Path) -> io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT,
    };
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let info = handle_info(&file)?;
    if info.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "directorio es un reparse point o symlink",
        ));
    }
    if info.attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "se esperaba un directorio",
        ));
    }
    if info.file_index == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "identidad de directorio inválida (file index 0)",
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn is_reparse_metadata(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse_metadata(_meta: &fs::Metadata) -> bool {
    false
}

fn ensure_safe_directory(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|error| format!("Directorio inaccesible {}: {error}", path.display()))?;
    if meta.file_type().is_symlink() || is_reparse_metadata(&meta) {
        return Err(format!(
            "Directorio rechazado por symlink/reparse point: {}",
            path.display()
        ));
    }
    if !meta.is_dir() {
        return Err(format!("Se esperaba un directorio en {}", path.display()));
    }
    #[cfg(windows)]
    verify_directory_handle(path).map_err(|error| {
        format!(
            "Identidad de directorio inválida {}: {error}",
            path.display()
        )
    })?;
    Ok(())
}

fn ensure_safe_directory_io(path: &Path) -> io::Result<()> {
    ensure_safe_directory(path)
        .map_err(|message| io::Error::new(io::ErrorKind::InvalidData, message))
}

fn validate_path_syntax(path: &Path) -> Result<(), String> {
    if !path.is_absolute() {
        return Err(format!("La ruta debe ser absoluta: {}", path.display()));
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
    {
        return Err(format!(
            "La ruta no puede contener '.' ni '..': {}",
            path.display()
        ));
    }
    Ok(())
}

fn expected_data_dir() -> PathBuf {
    #[cfg(windows)]
    if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|value| !value.is_empty()) {
        return PathBuf::from(local).join("com.tblendinger.syspulse");
    }
    std::env::temp_dir().join("syspulse-desktop")
}

fn paths_match_platform(left: &Path, right: &Path) -> bool {
    #[cfg(windows)]
    {
        let mut left_components = left.components();
        let mut right_components = right.components();
        loop {
            match (left_components.next(), right_components.next()) {
                (None, None) => return true,
                (Some(left_component), Some(right_component)) => {
                    let left_text = left_component.as_os_str().to_string_lossy();
                    let right_text = right_component.as_os_str().to_string_lossy();
                    if left_text.to_lowercase() != right_text.to_lowercase() {
                        return false;
                    }
                }
                _ => return false,
            }
        }
    }
    #[cfg(not(windows))]
    {
        left == right
    }
}

fn validate_cli_paths(
    job_path: &Path,
    out_path: &Path,
) -> Result<(PathBuf, PathBuf, String), String> {
    validate_cli_paths_with_root(job_path, out_path, &expected_data_dir())
}

fn validate_cli_paths_with_root(
    job_path: &Path,
    out_path: &Path,
    expected_data_dir: &Path,
) -> Result<(PathBuf, PathBuf, String), String> {
    validate_path_syntax(job_path).map_err(|error| format!("Ruta de job inválida: {error}"))?;
    validate_path_syntax(out_path).map_err(|error| format!("Ruta de salida inválida: {error}"))?;

    if job_path.file_name().and_then(OsStr::to_str) != Some(JOB_FILE_NAME) {
        return Err(format!("El archivo de job debe llamarse {JOB_FILE_NAME}"));
    }
    if out_path.file_name().and_then(OsStr::to_str) != Some(OUT_FILE_NAME) {
        return Err(format!(
            "El archivo de salida debe llamarse {OUT_FILE_NAME}"
        ));
    }

    let job_dir = job_path
        .parent()
        .ok_or_else(|| "La ruta del job no tiene directorio".to_string())?;
    let out_dir = out_path
        .parent()
        .ok_or_else(|| "La ruta de salida no tiene directorio".to_string())?;
    if job_dir != out_dir {
        return Err("job.json y out.json deben estar en el mismo directorio".to_string());
    }

    let scan_dir_name = job_dir
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or_else(|| "El directorio del job no tiene un nombre válido".to_string())?;
    if !is_valid_report_id(scan_dir_name) {
        return Err(format!(
            "El directorio del trabajo debe ser un UUID válido: {scan_dir_name}"
        ));
    }

    let elevated_dir = job_dir
        .parent()
        .ok_or_else(|| "El directorio del job no está bajo elevated/".to_string())?;
    if elevated_dir.file_name().and_then(OsStr::to_str) != Some(ELEVATED_DIR_NAME) {
        return Err(format!(
            "El trabajo elevado debe estar bajo <data_dir>/{ELEVATED_DIR_NAME}/<uuid>/"
        ));
    }
    let data_dir = elevated_dir
        .parent()
        .ok_or_else(|| "El directorio elevated/ no tiene data_dir".to_string())?;
    if data_dir.as_os_str().is_empty() {
        return Err("El directorio de datos está vacío".to_string());
    }
    if !paths_match_platform(data_dir, expected_data_dir) {
        return Err(format!(
            "El directorio de datos {} no coincide con el esperado",
            data_dir.display()
        ));
    }

    ensure_safe_directory(data_dir)?;
    ensure_safe_directory(elevated_dir)?;
    ensure_safe_directory(job_dir)?;

    Ok((
        job_path.to_path_buf(),
        out_path.to_path_buf(),
        scan_dir_name.to_string(),
    ))
}

fn read_file_verified(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || is_reparse_metadata(&meta) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "se rechazó un symlink o reparse point",
        ));
    }
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "se esperaba un archivo regular",
        ));
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let before = handle_identity(&file)?;
        let mut bytes = Vec::new();
        let mut limited = (&file).take(max_bytes.saturating_add(1));
        limited.read_to_end(&mut bytes)?;
        if bytes.len() as u64 > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "el archivo excede el tamaño máximo permitido",
            ));
        }
        let after = handle_identity(&file)?;
        if before != after {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "la identidad del archivo cambió durante la lectura",
            ));
        }
        Ok(bytes)
    }

    #[cfg(not(windows))]
    {
        let mut file = fs::File::open(path)?;
        let mut bytes = Vec::new();
        (&mut file)
            .take(max_bytes.saturating_add(1))
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "el archivo excede el tamaño máximo permitido",
            ));
        }
        Ok(bytes)
    }
}

fn write_file_atomic_verified(target: &Path, content: &[u8]) -> io::Result<()> {
    let parent = target
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "ruta sin directorio"))?;
    let file_name = target
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "nombre de archivo inválido"))?;
    ensure_safe_directory_io(parent)?;

    let temporary = parent.join(format!(
        ".{file_name}.{}.{}.tmp",
        std::process::id(),
        Uuid::new_v4()
    ));
    let mut renamed = false;
    let result = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        #[cfg(windows)]
        let temporary_identity = handle_identity(&file)?;
        file.write_all(content)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, target)?;
        renamed = true;

        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
            let final_file = OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(target)?;
            let final_identity = handle_identity(&final_file)?;
            if final_identity != temporary_identity {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "la identidad del archivo final no coincide con el temporal",
                ));
            }
        }

        #[cfg(not(windows))]
        {
            let meta = fs::symlink_metadata(target)?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "el destino no es un archivo regular",
                ));
            }
        }
        Ok(())
    })();

    if result.is_err() && !renamed {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(any(windows, test))]
fn remove_job_dir(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() || is_reparse_metadata(&meta) {
        let _ = fs::remove_dir(path);
        let _ = fs::remove_file(path);
        return;
    }
    if meta.is_dir() {
        let _ = fs::remove_dir_all(path);
    }
}

#[cfg(any(windows, test))]
struct JobDirGuard {
    path: PathBuf,
}

#[cfg(any(windows, test))]
impl JobDirGuard {
    fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

#[cfg(any(windows, test))]
impl Drop for JobDirGuard {
    fn drop(&mut self) {
        remove_job_dir(&self.path);
    }
}

#[cfg(any(windows, test))]
fn cleanup_stale_elevated_dirs(root: &Path, max_age: Duration) -> usize {
    let Ok(entries) = fs::read_dir(root) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !is_valid_report_id(name) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || is_reparse_metadata(&meta) || !meta.is_dir() {
            continue;
        }
        let stale = max_age.is_zero()
            || meta
                .modified()
                .ok()
                .and_then(|modified| modified.elapsed().ok())
                .is_some_and(|elapsed| elapsed >= max_age);
        if stale {
            remove_job_dir(&path);
            removed += 1;
        }
    }
    removed
}

#[cfg(windows)]
fn prepare_root(data_dir: &Path) -> Result<PathBuf, String> {
    fs::create_dir_all(data_dir).map_err(|error| {
        format!(
            "No se pudo crear el directorio de datos {}: {error}",
            data_dir.display()
        )
    })?;
    ensure_safe_directory(data_dir)?;
    let root = data_dir.join(ELEVATED_DIR_NAME);
    match fs::create_dir(&root) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => {
            return Err(format!(
                "No se pudo crear el directorio elevado {}: {error}",
                root.display()
            ));
        }
    }
    ensure_safe_directory(&root)?;
    Ok(root)
}

#[cfg(windows)]
fn effective_timeout_ms(timeout_ms: Option<u64>) -> u64 {
    timeout_ms
        .unwrap_or(ELEVATED_JOB_TIMEOUT_MS)
        .clamp(1, ELEVATED_JOB_TIMEOUT_MS)
}

fn failure_result(scan_id: &str, error: String) -> ElevatedJobResult {
    ElevatedJobResult {
        version: ELEVATED_JOB_VERSION,
        scan_id: scan_id.to_string(),
        ok: false,
        finished_at: iso_now_millis(),
        elevated: true,
        processes: Vec::new(),
        persistence: Vec::new(),
        coverage: Vec::new(),
        error: Some(error),
    }
}

fn finish_cli_result(out_path: &Path, result: ElevatedJobResult) -> Result<(), String> {
    let ok = result.ok;
    let error = result.error.clone();
    let bytes = serde_json::to_vec(&result)
        .map_err(|error| format!("No se pudo serializar out.json: {error}"))?;
    write_file_atomic_verified(out_path, &bytes)
        .map_err(|error| format!("No se pudo escribir out.json: {error}"))?;
    if ok {
        Ok(())
    } else {
        Err(error.unwrap_or_else(|| "El trabajo elevado falló".to_string()))
    }
}

/// Punto de entrada del subproceso `--elevated-job`: valida las rutas, lee
/// `job.json` de forma segura, ejecuta el trabajo headless y escribe `out.json`
/// atómicamente. El `main` traduce `Ok` a código 0 y `Err` a código 1.
pub fn run_elevated_job_cli(job_path: &Path, out_path: &Path) -> Result<(), String> {
    let (job_path, out_path, scan_id) = validate_cli_paths(job_path, out_path)?;
    run_elevated_job_cli_validated(&job_path, &out_path, &scan_id)
}

fn run_elevated_job_cli_validated(
    job_path: &Path,
    out_path: &Path,
    scan_id: &str,
) -> Result<(), String> {
    let job_bytes = match read_file_verified(job_path, MAX_JOB_BYTES) {
        Ok(bytes) => bytes,
        Err(error) => {
            let message = format!("No se pudo leer job.json de forma segura: {error}");
            return finish_cli_result(out_path, failure_result(scan_id, message.clone()))
                .and(Err(message));
        }
    };

    let job = match String::from_utf8(job_bytes)
        .map_err(|_| "Job inválido: job.json no es UTF-8 válido".to_string())
        .and_then(|text| parse_elevated_job(&text))
    {
        Ok(job) => job,
        Err(error) => {
            return finish_cli_result(out_path, failure_result(scan_id, error.clone()))
                .and(Err(error));
        }
    };

    if job.scan_id != scan_id {
        let message =
            "Job inválido: el scanId no coincide con el directorio del trabajo".to_string();
        return finish_cli_result(out_path, failure_result(scan_id, message.clone()))
            .and(Err(message));
    }

    let runner = SystemCommandRunner::new();
    let host = get_host_info();
    let result = ejecutar_elevated_job_headless(&job, &runner, &host, None);
    finish_cli_result(out_path, result)
}

#[cfg(test)]
fn run_elevated_job_cli_with_root(
    job_path: &Path,
    out_path: &Path,
    expected_data_dir: &Path,
) -> Result<(), String> {
    let (job_path, out_path, scan_id) =
        validate_cli_paths_with_root(job_path, out_path, expected_data_dir)?;
    run_elevated_job_cli_validated(&job_path, &out_path, &scan_id)
}

/// Proveedor de elevación para el motor de diagnóstico: escribe el job, lanza
/// la copia elevada del ejecutable y lee la salida validada.
#[derive(Debug, Clone)]
pub struct WindowsElevationProvider {
    data_dir: PathBuf,
}

impl WindowsElevationProvider {
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
        }
    }
}

impl ElevationProvider for WindowsElevationProvider {
    fn elevate(
        &self,
        request: &ElevatedJobRequest,
        cancel: Option<&CancelToken>,
    ) -> Result<ElevatedPayload, ElevationError> {
        #[cfg(not(windows))]
        {
            let _ = (request, cancel);
            Err(ElevationError::Unsupported)
        }

        #[cfg(windows)]
        {
            self.elevate_windows(request, cancel)
        }
    }
}

#[cfg(windows)]
impl WindowsElevationProvider {
    fn elevate_windows(
        &self,
        request: &ElevatedJobRequest,
        cancel: Option<&CancelToken>,
    ) -> Result<ElevatedPayload, ElevationError> {
        let errors = validate_elevated_job(request);
        if !errors.is_empty() {
            return Err(ElevationError::Failed(format!(
                "Job inválido: {}",
                errors.join("; ")
            )));
        }

        let root = prepare_root(&self.data_dir).map_err(ElevationError::Failed)?;
        let _ = cleanup_stale_elevated_dirs(&root, Duration::from_millis(ELEVATED_JOB_TIMEOUT_MS));

        let scan_dir = root.join(&request.scan_id);
        fs::create_dir(&scan_dir).map_err(|error| {
            ElevationError::Failed(format!(
                "No se pudo crear el directorio del trabajo elevado: {error}"
            ))
        })?;
        let _guard = JobDirGuard::new(scan_dir.clone());

        let job_path = scan_dir.join(JOB_FILE_NAME);
        let out_path = scan_dir.join(OUT_FILE_NAME);
        let job_json = serde_json::to_vec(request).map_err(|error| {
            ElevationError::Failed(format!("No se pudo serializar job.json: {error}"))
        })?;
        write_file_atomic_verified(&job_path, &job_json).map_err(|error| {
            ElevationError::Failed(format!("No se pudo escribir job.json: {error}"))
        })?;

        launch_and_wait(
            &job_path,
            &out_path,
            &request.scan_id,
            effective_timeout_ms(request.timeout_ms),
            cancel,
        )
    }
}

#[cfg(windows)]
fn quote_windows_argument(path: &Path) -> Result<String, ElevationError> {
    let text = path.to_str().ok_or_else(|| {
        ElevationError::Failed("La ruta del trabajo elevado no es UTF-16 válida".to_string())
    })?;
    if text.is_empty()
        || text.contains('"')
        || text.contains('\0')
        || text.contains('\n')
        || text.contains('\r')
    {
        return Err(ElevationError::Failed(
            "La ruta del trabajo elevado contiene caracteres no permitidos".to_string(),
        ));
    }
    let trailing_backslashes = text.chars().rev().take_while(|ch| *ch == '\\').count();
    let mut quoted = String::with_capacity(text.len() + trailing_backslashes + 2);
    quoted.push('"');
    quoted.push_str(text);
    for _ in 0..trailing_backslashes {
        quoted.push('\\');
    }
    quoted.push('"');
    Ok(quoted)
}

#[cfg(windows)]
fn wide_null(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
struct ProcessHandle(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for ProcessHandle {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

#[cfg(windows)]
fn terminate_process(handle: windows_sys::Win32::Foundation::HANDLE) {
    use windows_sys::Win32::System::Threading::{TerminateProcess, WaitForSingleObject};
    unsafe {
        TerminateProcess(handle, 1);
        WaitForSingleObject(handle, 5_000);
    }
}

#[cfg(windows)]
fn launch_and_wait(
    job_path: &Path,
    out_path: &Path,
    scan_id: &str,
    timeout_ms: u64,
    cancel: Option<&CancelToken>,
) -> Result<ElevatedPayload, ElevationError> {
    use windows_sys::Win32::Foundation::{GetLastError, WAIT_FAILED, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows_sys::Win32::UI::Shell::{
        SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let exe = std::env::current_exe().map_err(|error| {
        ElevationError::Failed(format!("No se pudo resolver el ejecutable actual: {error}"))
    })?;
    let job_arg = quote_windows_argument(job_path)?;
    let out_arg = quote_windows_argument(out_path)?;
    let parameters = format!("--elevated-job {job_arg} {out_arg}");

    let verb = wide_null("runas");
    let file = wide_null(&exe.to_string_lossy());
    let params = wide_null(&parameters);

    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS;
    info.hwnd = std::ptr::null_mut();
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = params.as_ptr();
    info.lpDirectory = std::ptr::null();
    info.nShow = SW_HIDE;

    let launched = unsafe { ShellExecuteExW(&mut info) };
    if launched == 0 {
        let code = unsafe { GetLastError() };
        if code == UAC_CANCELLED {
            return Err(ElevationError::Denied {
                code: UAC_CANCELLED,
            });
        }
        return Err(ElevationError::Failed(format!(
            "ShellExecuteExW falló (código {code})"
        )));
    }
    if info.hProcess.is_null() {
        return Err(ElevationError::Failed(
            "ShellExecuteExW no devolvió handle del proceso elevado".to_string(),
        ));
    }
    let process = ProcessHandle(info.hProcess);
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);

    loop {
        if cancel.is_some_and(CancelToken::is_cancelled) {
            terminate_process(process.0);
            return Err(ElevationError::Failed("Elevación cancelada".to_string()));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            terminate_process(process.0);
            return Err(ElevationError::Timeout { timeout_ms });
        }
        let wait_ms = (remaining.as_millis() as u64)
            .min(u64::from(CANCEL_POLL_INTERVAL_MS))
            .max(1) as u32;
        let waited = unsafe { WaitForSingleObject(process.0, wait_ms) };
        if waited == WAIT_OBJECT_0 {
            break;
        }
        if waited == WAIT_FAILED {
            let code = unsafe { GetLastError() };
            return Err(ElevationError::Failed(format!(
                "WaitForSingleObject falló (código {code})"
            )));
        }
    }

    let mut exit_code: u32 = 0;
    let got_exit = unsafe { GetExitCodeProcess(process.0, &mut exit_code) };
    let exit_code = if got_exit == 0 { 1 } else { exit_code };
    drop(process);

    let out_bytes = match read_file_verified(out_path, MAX_OUT_BYTES) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Err(ElevationError::Failed(format!(
                "El subproceso elevado no generó out.json (código {exit_code})"
            )));
        }
        Err(error) => {
            return Err(ElevationError::InvalidOutput(format!(
                "out.json no pasó la validación de archivo: {error}"
            )));
        }
    };
    let result: ElevatedJobResult = serde_json::from_slice(&out_bytes)
        .map_err(|error| ElevationError::InvalidOutput(format!("out.json inválido: {error}")))?;
    match result.into_payload(scan_id) {
        Ok(payload) => Ok(payload),
        Err(message)
            if message.starts_with("Salida elevada inválida")
                || message.contains("no corresponde al scanId") =>
        {
            Err(ElevationError::InvalidOutput(message))
        }
        Err(message) => Err(ElevationError::Failed(message)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    const SCAN_ID: &str = "123e4567-e89b-12d3-a456-426614174000";

    fn make_tree() -> (tempfile::TempDir, PathBuf, PathBuf, String) {
        let root = tempdir().expect("tempdir");
        let scan_id = Uuid::new_v4().to_string();
        let scan_dir = root.path().join(ELEVATED_DIR_NAME).join(&scan_id);
        fs::create_dir_all(&scan_dir).expect("scan dir");
        let job = scan_dir.join(JOB_FILE_NAME);
        let out = scan_dir.join(OUT_FILE_NAME);
        (root, job, out, scan_id)
    }

    #[test]
    fn detecta_exactamente_los_argumentos_elevados() {
        let job = OsString::from(r"C:\data\elevated\uuid\job.json");
        let out = OsString::from(r"C:\data\elevated\uuid\out.json");
        let parsed = parse_elevated_job_args(vec![
            OsString::from("--elevated-job"),
            job.clone(),
            out.clone(),
        ]);
        assert_eq!(parsed, Some((PathBuf::from(&job), PathBuf::from(&out))));

        assert!(parse_elevated_job_args(Vec::<OsString>::new()).is_none());
        assert!(
            parse_elevated_job_args(vec![OsString::from("--elevated-job"), job.clone()]).is_none()
        );
        assert!(
            parse_elevated_job_args(vec![
                OsString::from("--elevated-job"),
                job.clone(),
                out.clone(),
                OsString::from("extra"),
            ])
            .is_none()
        );
        assert!(
            parse_elevated_job_args(vec![OsString::from("--otro"), job.clone(), out.clone()])
                .is_none()
        );
        assert!(
            parse_elevated_job_args(vec![OsString::from("--elevated-job"), OsString::new(), out,])
                .is_none()
        );
    }

    #[test]
    fn valida_rutas_estrictamente_bajo_elevated_uuid() {
        let (tmp, job, out, scan_id) = make_tree();
        let expected = tmp.path();
        let (valid_job, valid_out, valid_id) =
            validate_cli_paths_with_root(&job, &out, expected).expect("rutas válidas");
        assert_eq!(valid_job, job);
        assert_eq!(valid_out, out);
        assert_eq!(valid_id, scan_id);

        let outside_job = tmp.path().join(JOB_FILE_NAME);
        let outside_out = tmp.path().join(OUT_FILE_NAME);
        assert!(validate_cli_paths_with_root(&outside_job, &outside_out, expected).is_err());

        let bad_id_dir = tmp.path().join(ELEVATED_DIR_NAME).join("no-es-uuid");
        fs::create_dir_all(&bad_id_dir).unwrap();
        assert!(
            validate_cli_paths_with_root(
                &bad_id_dir.join(JOB_FILE_NAME),
                &bad_id_dir.join(OUT_FILE_NAME),
                expected,
            )
            .is_err()
        );

        let traversal_job = tmp
            .path()
            .join(ELEVATED_DIR_NAME)
            .join(SCAN_ID)
            .join("..")
            .join(&scan_id)
            .join(JOB_FILE_NAME);
        assert!(validate_cli_paths_with_root(&traversal_job, &out, expected).is_err());

        let other_dir = tmp.path().join(ELEVATED_DIR_NAME).join(SCAN_ID);
        fs::create_dir_all(&other_dir).unwrap();
        assert!(
            validate_cli_paths_with_root(&other_dir.join(JOB_FILE_NAME), &out, expected).is_err()
        );

        let wrong_name = job.parent().unwrap().join("otro.json");
        assert!(validate_cli_paths_with_root(&wrong_name, &out, expected).is_err());
        assert!(
            validate_cli_paths_with_root(&job, &job.parent().unwrap().join("salida.txt"), expected)
                .is_err()
        );
        assert!(
            validate_cli_paths_with_root(Path::new("job.json"), Path::new("out.json"), expected)
                .is_err()
        );

        let unexpected_root = tempdir().expect("otro tempdir");
        assert!(validate_cli_paths_with_root(&job, &out, unexpected_root.path()).is_err());
    }

    #[test]
    fn escritura_atomica_lectura_verificada_y_limpieza_del_directorio() {
        let (_tmp, job, _out, _scan_id) = make_tree();
        let scan_dir = job.parent().unwrap().to_path_buf();

        let guard = JobDirGuard::new(scan_dir.clone());
        write_file_atomic_verified(&job, b"contenido de prueba").expect("escritura");
        assert_eq!(
            read_file_verified(&job, 1024).expect("lectura"),
            b"contenido de prueba"
        );
        assert!(read_file_verified(&job, 4).is_err());

        let leftovers: Vec<_> = fs::read_dir(&scan_dir)
            .unwrap()
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty());

        drop(guard);
        assert!(!scan_dir.exists());
    }

    #[test]
    fn limpia_directorios_huerfanos_solo_con_nombre_uuid() {
        let root = tempdir().expect("tempdir");
        let elevated = root.path().join(ELEVATED_DIR_NAME);
        let stale_a = elevated.join(Uuid::new_v4().to_string());
        let stale_b = elevated.join(Uuid::new_v4().to_string());
        let unknown = elevated.join("no-uuid");
        fs::create_dir_all(&stale_a).unwrap();
        fs::create_dir_all(&stale_b).unwrap();
        fs::create_dir_all(&unknown).unwrap();
        write_file_atomic_verified(&stale_a.join(JOB_FILE_NAME), b"{}").unwrap();

        let removed = cleanup_stale_elevated_dirs(&elevated, Duration::ZERO);
        assert_eq!(removed, 2);
        assert!(!stale_a.exists());
        assert!(!stale_b.exists());
        assert!(unknown.exists());
    }

    #[test]
    fn cli_escribe_salida_de_error_atomica_sin_ejecutar_colectores() {
        let (tmp, job, out, scan_id) = make_tree();
        write_file_atomic_verified(&job, b"{esto no es json").unwrap();

        let error = run_elevated_job_cli_with_root(&job, &out, tmp.path())
            .expect_err("debe fallar el job inválido");
        assert!(error.starts_with("Job inválido:"), "{error}");

        let bytes = read_file_verified(&out, 1024 * 1024).expect("out.json");
        let result: ElevatedJobResult = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(result.version, ELEVATED_JOB_VERSION);
        assert_eq!(result.scan_id, scan_id);
        assert!(!result.ok);
        assert!(result.elevated);
        assert!(result.processes.is_empty());
        assert!(result.persistence.is_empty());
        assert!(
            result
                .error
                .as_deref()
                .is_some_and(|message| message.starts_with("Job inválido:"))
        );
    }

    #[test]
    fn cli_rechaza_job_con_modulo_no_permitido() {
        let (tmp, job, out, scan_id) = make_tree();
        let job_json = format!(r#"{{"version":1,"scanId":"{scan_id}","modules":["network"]}}"#);
        write_file_atomic_verified(&job, job_json.as_bytes()).unwrap();

        let error = run_elevated_job_cli_with_root(&job, &out, tmp.path())
            .expect_err("módulo no permitido");
        assert!(error.contains("network"), "{error}");
        let bytes = read_file_verified(&out, 1024 * 1024).expect("out.json");
        let result: ElevatedJobResult = serde_json::from_slice(&bytes).expect("json");
        assert!(!result.ok);
        assert_eq!(result.scan_id, scan_id);
        assert!(
            result
                .error
                .as_deref()
                .is_some_and(|message| message.contains("network"))
        );
    }
}
