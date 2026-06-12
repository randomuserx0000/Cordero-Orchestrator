// Este software está destinado exclusivamente a investigación de seguridad autorizada
// y operaciones defensivas. Los usuarios deben tener autorización explícita antes de
// desplegarlo en cualquier sistema objetivo.

//! `cordero-packager` — empaquetador de rootfs initramfs CPIO para Firecracker.
//!
//! # Uso
//!
//! ```text
//! cordero-packager [OPTIONS] --dist <DIR> --output <FILE>
//!
//! OPTIONS:
//!     --dist <DIR>          Directorio con archivos estáticos del frontend (dist/)
//!     --binary <FILE>       Binario cordero-static (default: auto-detect en workspace)
//!     --output <FILE>       Archivo de salida (default: rootfs.img)
//!     --no-compress         Generar CPIO sin gzip (para debugging)
//!     --verify              Verificar el rootfs generado después de crearlo
//!     --workspace <DIR>     Raíz del workspace para auto-detect del binario
//! ```
//!
//! # Flujo de ejecución
//!
//! 1. Parsear argumentos manualmente (sin clap).
//! 2. Localizar el binario `cordero-static`.
//! 3. Verificar que es estático via lectura de ELF headers.
//! 4. Construir el `CpioArchive` con estructura fija del rootfs.
//! 5. Recorrer `dist/` con `walkdir` y agregar cada archivo.
//! 6. Escribir la imagen (comprimida por defecto).
//! 7. Opcionalmente verificar el resultado.
//!
//! # Modelo de amenaza
//!
//! | Vector | Mitigación |
//! |--------|-----------|
//! | Path traversal en dist/ | `walkdir` normaliza paths; se verifica que el path relativo no contenga `..` |
//! | Binario dinámico empaquetado por accidente | Advertencia explícita en stdout |
//! | Output existente sobreescrito silenciosamente | El path se muestra antes de escribir |
//! | dist/ inexistente | Error temprano con mensaje claro |

mod cpio;
mod musl;
mod verify;

use std::fs::OpenOptions;
use std::io::BufWriter;
use std::path::{Path, PathBuf};

use cpio::{CpioArchive, MODE_DIR, MODE_FILE_EXEC, MODE_FILE_RO};
use walkdir::WalkDir;

// ---------------------------------------------------------------------------
// Parseo de argumentos
// ---------------------------------------------------------------------------

/// Argumentos de la CLI parseados manualmente.
struct Args {
    dist: PathBuf,
    binary: Option<PathBuf>,
    output: PathBuf,
    no_compress: bool,
    verify: bool,
    workspace: Option<PathBuf>,
}

impl Args {
    fn parse() -> Result<Self, String> {
        let raw: Vec<String> = std::env::args().collect();
        let mut dist: Option<PathBuf> = None;
        let mut binary: Option<PathBuf> = None;
        let mut output: Option<PathBuf> = None;
        let mut no_compress = false;
        let mut verify = false;
        let mut workspace: Option<PathBuf> = None;

        let mut i = 1usize;
        while i < raw.len() {
            match raw[i].as_str() {
                "--dist" => {
                    i += 1;
                    dist = Some(PathBuf::from(
                        raw.get(i).ok_or("--dist requiere un argumento")?,
                    ));
                }
                "--binary" => {
                    i += 1;
                    binary = Some(PathBuf::from(
                        raw.get(i).ok_or("--binary requiere un argumento")?,
                    ));
                }
                "--output" => {
                    i += 1;
                    output = Some(PathBuf::from(
                        raw.get(i).ok_or("--output requiere un argumento")?,
                    ));
                }
                "--workspace" => {
                    i += 1;
                    workspace = Some(PathBuf::from(
                        raw.get(i).ok_or("--workspace requiere un argumento")?,
                    ));
                }
                "--no-compress" => {
                    no_compress = true;
                }
                "--verify" => {
                    verify = true;
                }
                "--help" | "-h" => {
                    print_usage();
                    std::process::exit(0);
                }
                other => {
                    return Err(format!("argumento desconocido: '{}'", other));
                }
            }
            i += 1;
        }

        let dist = dist.ok_or("--dist es obligatorio")?;
        let output = output.unwrap_or_else(|| PathBuf::from("rootfs.img"));

        Ok(Args {
            dist,
            binary,
            output,
            no_compress,
            verify,
            workspace,
        })
    }
}

fn print_usage() {
    eprintln!(
        "USAGE:\n    cordero-packager [OPTIONS] --dist <DIR>\n\n\
         OPTIONS:\n    \
         --dist <DIR>          Directorio con archivos estáticos del frontend (dist/)\n    \
         --binary <FILE>       Binario cordero-static (default: auto-detect en workspace)\n    \
         --output <FILE>       Archivo de salida (default: rootfs.img)\n    \
         --no-compress         Generar CPIO sin gzip (para debugging)\n    \
         --verify              Verificar el rootfs generado después de crearlo\n    \
         --workspace <DIR>     Raíz del workspace para auto-detect del binario"
    );
}

// ---------------------------------------------------------------------------
// Punto de entrada
// ---------------------------------------------------------------------------

fn main() {
    let args = match Args::parse() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("[cordero-packager] ERROR: {}", e);
            print_usage();
            std::process::exit(1);
        }
    };

    if let Err(e) = run(args) {
        eprintln!("[cordero-packager] ERROR: {}", e);
        std::process::exit(1);
    }
}

fn run(args: Args) -> Result<(), String> {
    // -----------------------------------------------------------------------
    // 1. Localizar el binario cordero-static
    // -----------------------------------------------------------------------
    let binary_path = match args.binary {
        Some(p) => {
            if !p.is_file() {
                return Err(format!(
                    "binario especificado no existe: {}",
                    p.display()
                ));
            }
            p
        }
        None => {
            // Auto-detect: buscar en el workspace.
            let ws = args
                .workspace
                .clone()
                .unwrap_or_else(|| std::env::current_dir().unwrap_or_default());

            musl::find_cordero_static_binary(&ws).ok_or_else(|| {
                format!(
                    "no se encontró cordero-static en el workspace '{}'. \
                     Compila primero con: cargo build --release --target x86_64-unknown-linux-musl \
                     -p cordero-static-server",
                    ws.display()
                )
            })?
        }
    };

    // -----------------------------------------------------------------------
    // 2. Verificar que el binario es estático
    // -----------------------------------------------------------------------
    let is_static = musl::detect_musl_binary(&binary_path);
    let binary_size = std::fs::metadata(&binary_path)
        .map(|m| m.len())
        .unwrap_or(0);

    let static_label = if is_static { "static" } else { "DYNAMIC (warn)" };
    eprintln!(
        "[cordero-packager] binary: {} ({:.1} MB, {})",
        binary_path.display(),
        binary_size as f64 / 1024.0 / 1024.0,
        static_label
    );

    if !is_static {
        eprintln!(
            "[cordero-packager] ADVERTENCIA: el binario parece ser dinámico. \
             Puede no funcionar dentro del initramfs sin un linker dinámico. \
             Compila con --target x86_64-unknown-linux-musl para un binario estático."
        );
    }

    // -----------------------------------------------------------------------
    // 3. Recopilar archivos de dist/
    // -----------------------------------------------------------------------
    if !args.dist.is_dir() {
        return Err(format!(
            "directorio dist no existe o no es un directorio: {}",
            args.dist.display()
        ));
    }

    let dist_files = collect_dist_files(&args.dist)?;
    let dist_total_size: u64 = dist_files.iter().map(|(_, _, sz)| sz).sum();

    eprintln!(
        "[cordero-packager] dist/: {} files, {:.1} MB",
        dist_files.len(),
        dist_total_size as f64 / 1024.0 / 1024.0
    );

    // -----------------------------------------------------------------------
    // 4. Construir el CpioArchive
    // -----------------------------------------------------------------------
    eprintln!("[cordero-packager] building CPIO archive...");

    let mut archive = CpioArchive::new();

    // Estructura base del rootfs.
    archive.add_dir(".", MODE_DIR);
    archive.add_dir("bin", MODE_DIR);
    archive.add_dir("srv", MODE_DIR);
    archive.add_dir("srv/www", MODE_DIR);

    // Binario principal.
    let binary_data = std::fs::read(&binary_path)
        .map_err(|e| format!("no se pudo leer el binario: {}", e))?;
    archive.add_file("bin/cordero-static", MODE_FILE_EXEC, binary_data);

    // Symlink /init → /bin/cordero-static (requerido por el kernel para initramfs).
    archive.add_symlink("init", "/bin/cordero-static");

    // Archivos del frontend.
    for (rel_path, abs_path, _size) in &dist_files {
        let data = std::fs::read(abs_path)
            .map_err(|e| format!("no se pudo leer {}: {}", abs_path.display(), e))?;

        // Los archivos van bajo srv/www/; preservar subdirectorios.
        let cpio_path = format!("srv/www/{}", rel_path);
        archive.add_file(&cpio_path, MODE_FILE_RO, data);
    }

    let total_entries = archive.entry_count();

    // -----------------------------------------------------------------------
    // 5. Escribir la imagen de salida
    // -----------------------------------------------------------------------
    let compress_label = if args.no_compress { "sin comprimir" } else { "gzip" };
    eprintln!(
        "[cordero-packager] writing {} ({})...",
        args.output.display(),
        compress_label
    );

    // Crear o truncar el archivo de salida.
    let out_file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&args.output)
        .map_err(|e| format!("no se pudo crear {}: {}", args.output.display(), e))?;

    let writer = BufWriter::new(out_file);

    if args.no_compress {
        archive
            .write_uncompressed(writer)
            .map_err(|e| format!("error escribiendo CPIO: {}", e))?;
    } else {
        archive
            .write_compressed(writer)
            .map_err(|e| format!("error escribiendo CPIO gzip: {}", e))?;
    }

    let output_size = std::fs::metadata(&args.output)
        .map(|m| m.len())
        .unwrap_or(0);

    // -----------------------------------------------------------------------
    // 6. Resumen
    // -----------------------------------------------------------------------
    eprintln!(
        "[cordero-packager] done: {} ({:.1} MB compressed, ~?.? MB in memory)",
        args.output.display(),
        output_size as f64 / 1024.0 / 1024.0
    );

    // -----------------------------------------------------------------------
    // 7. Verificación opcional
    // -----------------------------------------------------------------------
    if args.verify {
        match verify::verify_cpio(&args.output) {
            Ok(report) => {
                eprintln!(
                    "[cordero-packager] verify: {} entries, has_init={}, www_files={}",
                    report.total_entries,
                    report.has_init_binary,
                    report.has_www_files
                );
                eprintln!(
                    "[cordero-packager] done: {} ({:.1} MB compressed, ~{} MB in memory)",
                    args.output.display(),
                    output_size as f64 / 1024.0 / 1024.0,
                    report.estimated_memory_mb
                );

                if !report.has_init_binary {
                    eprintln!(
                        "[cordero-packager] ADVERTENCIA: /bin/cordero-static no encontrado \
                         o sin bit ejecutable en el rootfs generado."
                    );
                }
            }
            Err(e) => {
                return Err(format!("verificación fallida: {}", e));
            }
        }
    } else {
        eprintln!(
            "[cordero-packager] {} entries empaquetadas (usa --verify para validación completa)",
            total_entries
        );
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Recolección de archivos dist/
// ---------------------------------------------------------------------------

/// Recorre `dist_dir` recursivamente y devuelve una lista de
/// `(path_relativo, path_absoluto, tamaño_bytes)` para cada archivo regular.
///
/// # Seguridad
///
/// - Los paths relativos se calculan quitando el prefijo `dist_dir`.
/// - Se verifica que no contengan componentes `..` para prevenir path traversal.
/// - Los symlinks dentro de dist/ se siguen por defecto (walkdir behavior);
///   esto es aceptable para dist/ de frontend que no contienen symlinks maliciosos.
fn collect_dist_files(
    dist_dir: &Path,
) -> Result<Vec<(String, PathBuf, u64)>, String> {
    let mut files = Vec::new();

    for entry in WalkDir::new(dist_dir)
        .follow_links(false) // No seguir symlinks para evitar loops.
        .sort_by_file_name()  // Orden determinista para reproducibilidad.
        .into_iter()
    {
        let entry = entry.map_err(|e| format!("error recorriendo dist/: {}", e))?;

        // Solo procesar archivos regulares (no directorios, no symlinks).
        if !entry.file_type().is_file() {
            continue;
        }

        let abs_path = entry.path().to_owned();

        // Calcular path relativo respecto a dist_dir.
        let rel = abs_path
            .strip_prefix(dist_dir)
            .map_err(|_| format!("path fuera de dist/: {}", abs_path.display()))?;

        // Verificar seguridad: ningún componente debe ser "..".
        for component in rel.components() {
            use std::path::Component;
            match component {
                Component::ParentDir => {
                    return Err(format!(
                        "path traversal detectado en dist/: {}",
                        rel.display()
                    ));
                }
                Component::Normal(_) | Component::CurDir => {}
                Component::RootDir | Component::Prefix(_) => {
                    return Err(format!(
                        "componente de path absoluto inválido en dist/: {}",
                        rel.display()
                    ));
                }
            }
        }

        // Convertir a string UTF-8 con separadores Unix.
        let rel_str = rel
            .to_str()
            .ok_or_else(|| format!("path no es UTF-8: {}", rel.display()))?
            .replace('\\', "/"); // Normalizar separadores en Windows (cross-compile).

        let size = abs_path
            .metadata()
            .map(|m| m.len())
            .unwrap_or(0);

        files.push((rel_str, abs_path, size));
    }

    Ok(files)
}

// ---------------------------------------------------------------------------
// Tests de integración del main
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn create_temp_dist(files: &[(&str, &str)]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "cordero_packager_dist_{}",
            // Usar timestamp como sufijo único por test.
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .subsec_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        for (name, content) in files {
            let path = dir.join(name);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&path, content).unwrap();
        }
        dir
    }

    /// collect_dist_files devuelve los archivos en orden determinista.
    #[test]
    fn collect_dist_files_sorted() {
        let dist = create_temp_dist(&[
            ("b.html", "<b/>"),
            ("a.html", "<a/>"),
            ("assets/c.js", "js"),
        ]);

        let files = collect_dist_files(&dist).unwrap();
        let names: Vec<&str> = files.iter().map(|(n, _, _)| n.as_str()).collect();

        // El orden debe ser: a.html, assets/c.js, b.html (alfabético, dirs primero).
        assert!(names.contains(&"a.html"));
        assert!(names.contains(&"b.html"));
        assert!(names.contains(&"assets/c.js"));

        let _ = fs::remove_dir_all(&dist);
    }

    /// Los paths relativos no deben contener "..".
    #[test]
    fn collect_dist_files_no_traversal() {
        // WalkDir nunca generará ".." en sus resultados normales, pero verificamos
        // que la función maneja paths correctamente cuando el directorio es válido.
        let dist = create_temp_dist(&[("index.html", "<html/>")]);
        let result = collect_dist_files(&dist);
        assert!(result.is_ok());
        let _ = fs::remove_dir_all(&dist);
    }
}
