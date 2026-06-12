// Este software está destinado exclusivamente a investigación de seguridad autorizada
// y operaciones defensivas. Los usuarios deben tener autorización explícita antes de
// desplegarlo en cualquier sistema objetivo.

//! Verificación del archivo CPIO generado.
//!
//! Después de escribir `rootfs.img`, este módulo vuelve a leer el archivo y
//! verifica que la imagen sea estructuralmente correcta y contenga los
//! componentes mínimos para arrancar con Firecracker.
//!
//! # Invariantes verificados
//!
//! 1. El archivo existe y tiene tamaño > 0.
//! 2. Contiene la entrada `/bin/cordero-static` (o `bin/cordero-static`).
//! 3. Dicha entrada tiene el bit ejecutable (`mode & 0o111 != 0`).
//! 4. Contiene al menos un archivo bajo `srv/www/`.
//! 5. El archivo es un CPIO newc válido (magic `070701` en cada header).
//!
//! # Diseño fail-closed
//!
//! Si el archivo no puede ser leído o el formato es inválido, `verify_cpio`
//! devuelve `Err` en lugar de un reporte parcial. Esto evita que un rootfs
//! corrupto sea usado silenciosamente.

use std::io::{self, Read};
use std::path::Path;

use flate2::read::GzDecoder;

// ---------------------------------------------------------------------------
// Tipos públicos
// ---------------------------------------------------------------------------

/// Resultado de la verificación de un archivo CPIO.
#[derive(Debug)]
pub struct VerifyReport {
    /// Número total de entradas (sin contar el TRAILER).
    pub total_entries: usize,

    /// `true` si se encontró `bin/cordero-static` con bit ejecutable.
    pub has_init_binary: bool,

    /// Número de archivos encontrados bajo `srv/www/`.
    pub has_www_files: usize,

    /// Tamaño del archivo comprimido en bytes.
    /// Expuesto en la API pública para que los llamadores puedan incluirlo en
    /// reportes o logs; el compilador lo marca como no usado desde dentro del
    /// crate porque main.rs lo lee a través de `std::fs::metadata` directamente.
    #[allow(dead_code)]
    pub compressed_size: u64,

    /// Tamaño estimado en memoria (bytes descomprimidos / 1MB, redondeado arriba).
    pub estimated_memory_mb: u32,
}

/// Errores de verificación.
#[derive(Debug)]
pub enum VerifyError {
    /// El archivo no existe o no se puede abrir.
    Io(io::Error),

    /// El archivo tiene tamaño 0.
    EmptyFile,

    /// El magic del CPIO no coincide con `070701`.
    InvalidMagic { offset: usize, found: String },

    /// Un campo numérico en el header no es hex ASCII válido.
    MalformedHeader { offset: usize, field: &'static str },

    /// El archivo está truncado antes del fin del TRAILER.
    UnexpectedEof,
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VerifyError::Io(e) => write!(f, "error de I/O: {}", e),
            VerifyError::EmptyFile => write!(f, "el archivo rootfs está vacío"),
            VerifyError::InvalidMagic { offset, found } => write!(
                f,
                "magic CPIO inválido en offset {}: esperado '070701', encontrado '{}'",
                offset, found
            ),
            VerifyError::MalformedHeader { offset, field } => write!(
                f,
                "header CPIO malformado en offset {}: campo '{}' no es hex ASCII",
                offset, field
            ),
            VerifyError::UnexpectedEof => write!(f, "CPIO truncado: no se encontró TRAILER!!!"),
        }
    }
}

impl From<io::Error> for VerifyError {
    fn from(e: io::Error) -> Self {
        VerifyError::Io(e)
    }
}

// ---------------------------------------------------------------------------
// API pública
// ---------------------------------------------------------------------------

/// Verifica el archivo CPIO en `path` y devuelve un `VerifyReport`.
///
/// El archivo se lee completo en memoria para el análisis. Para rootfs de
/// tamaño razonable (<100MB) esto es aceptable. La función intenta leer el
/// archivo tanto si está comprimido con gzip como si no.
///
/// # Fail-closed
///
/// Cualquier error de parseo devuelve `Err`. No se devuelven reportes parciales.
pub fn verify_cpio(path: &Path) -> Result<VerifyReport, VerifyError> {
    // 1. Verificar que existe y tiene tamaño > 0.
    let metadata = std::fs::metadata(path).map_err(VerifyError::Io)?;
    let compressed_size = metadata.len();
    if compressed_size == 0 {
        return Err(VerifyError::EmptyFile);
    }

    // 2. Leer el archivo completo.
    let raw_bytes = std::fs::read(path).map_err(VerifyError::Io)?;

    // 3. Detectar si está comprimido con gzip (magic: 0x1f 0x8b).
    let decompressed = if raw_bytes.starts_with(&[0x1f, 0x8b]) {
        let mut decoder = GzDecoder::new(raw_bytes.as_slice());
        let mut buf = Vec::new();
        decoder.read_to_end(&mut buf).map_err(VerifyError::Io)?;
        buf
    } else {
        raw_bytes
    };

    // 4. Parsear entradas CPIO.
    parse_cpio_entries(&decompressed, compressed_size)
}

// ---------------------------------------------------------------------------
// Parseo interno
// ---------------------------------------------------------------------------

/// Parsea las entradas de un buffer CPIO descomprimido.
fn parse_cpio_entries(data: &[u8], compressed_size: u64) -> Result<VerifyReport, VerifyError> {
    let mut offset = 0usize;
    let mut total_entries = 0usize;
    let mut has_init_binary = false;
    let mut has_www_files = 0usize;
    let mut uncompressed_size = 0u64;

    loop {
        // ---- Header -------------------------------------------------------
        if offset + 110 > data.len() {
            return Err(VerifyError::UnexpectedEof);
        }

        let header_bytes = &data[offset..offset + 110];

        // Verificar magic.
        let magic = std::str::from_utf8(&header_bytes[0..6])
            .unwrap_or("??????");
        if magic != "070701" {
            return Err(VerifyError::InvalidMagic {
                offset,
                found: magic.to_owned(),
            });
        }

        // Extraer namesize y filesize del header.
        let namesize = parse_hex_field(header_bytes, 94, "namesize")
            .map_err(|field| VerifyError::MalformedHeader { offset, field })?;
        let filesize = parse_hex_field(header_bytes, 54, "filesize")
            .map_err(|field| VerifyError::MalformedHeader { offset, field })?;
        let mode = parse_hex_field(header_bytes, 14, "mode")
            .map_err(|field| VerifyError::MalformedHeader { offset, field })?;

        offset += 110;

        // ---- Nombre -------------------------------------------------------
        if offset + namesize as usize > data.len() {
            return Err(VerifyError::UnexpectedEof);
        }

        // El nombre incluye el null terminator; quitarlo para la comparación.
        let name_raw = &data[offset..offset + namesize as usize];
        let name_len_without_null = if namesize > 0 && name_raw[namesize as usize - 1] == 0 {
            namesize as usize - 1
        } else {
            namesize as usize
        };
        let name = std::str::from_utf8(&name_raw[..name_len_without_null])
            .unwrap_or("");

        // ---- Comprobar TRAILER --------------------------------------------
        if name == "TRAILER!!!" {
            break;
        }

        total_entries += 1;
        uncompressed_size += 110 + namesize as u64 + filesize as u64;

        // ---- Verificaciones de contenido ----------------------------------

        // Normalizar: quitar barra inicial si la hay.
        let name_norm = name.trim_start_matches('/');

        if name_norm == "bin/cordero-static" {
            // Verificar bit ejecutable.
            if mode & 0o111 != 0 {
                has_init_binary = true;
            }
        }

        if name_norm.starts_with("srv/www/") {
            // Solo contar archivos regulares, no directorios.
            let file_type = mode & 0o170_000;
            if file_type == 0o100_000 {
                has_www_files += 1;
            }
        }

        // ---- Avanzar sobre nombre + padding + datos + padding -------------
        let name_pad = pad4_after_header(namesize);
        offset += namesize as usize + name_pad;

        if filesize > 0 {
            if offset + filesize as usize > data.len() {
                return Err(VerifyError::UnexpectedEof);
            }
            offset += filesize as usize;
            let data_pad = (4 - (filesize % 4)) % 4;
            offset += data_pad as usize;
        }
    }

    let estimated_memory_mb = uncompressed_size.div_ceil(1024 * 1024) as u32;

    Ok(VerifyReport {
        total_entries,
        has_init_binary,
        has_www_files,
        compressed_size,
        estimated_memory_mb,
    })
}

/// Parsea un campo hexadecimal de 8 dígitos en el header CPIO.
///
/// `header` es el slice de 110 bytes del header. `field_offset` es el byte
/// de inicio del campo (0-indexed dentro del header).
fn parse_hex_field(header: &[u8], field_offset: usize, name: &'static str) -> Result<u32, &'static str> {
    let slice = &header[field_offset..field_offset + 8];
    let s = std::str::from_utf8(slice).map_err(|_| name)?;
    u32::from_str_radix(s, 16).map_err(|_| name)
}

/// Calcula el padding necesario tras el nombre (contando desde el inicio del header).
///
/// Idéntica a la función en `cpio.rs`; duplicada aquí para que `verify.rs`
/// no dependa de los internos del módulo hermano.
#[inline]
fn pad4_after_header(namesize: u32) -> usize {
    ((4 - ((110 + namesize) % 4)) % 4) as usize
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpio::{CpioArchive, MODE_DIR, MODE_FILE_EXEC, MODE_FILE_RO};
    use std::io::Write;

    /// Construye un CPIO en memoria con entradas predefinidas y ejecuta verify.
    fn build_test_cpio(with_binary: bool, www_files: usize) -> Vec<u8> {
        let mut archive = CpioArchive::new();
        archive.add_dir("bin", MODE_DIR);
        archive.add_dir("srv", MODE_DIR);
        archive.add_dir("srv/www", MODE_DIR);

        if with_binary {
            archive.add_file(
                "bin/cordero-static",
                MODE_FILE_EXEC,
                b"fake-elf-binary".to_vec(),
            );
            archive.add_symlink("init", "/bin/cordero-static");
        }

        for i in 0..www_files {
            archive.add_file(
                &format!("srv/www/file{}.html", i),
                MODE_FILE_RO,
                format!("<html>{}</html>", i).into_bytes(),
            );
        }

        let mut buf = Vec::new();
        archive.write_uncompressed(&mut buf).unwrap();
        buf
    }

    /// El reporte debe contar correctamente los archivos www.
    #[test]
    fn verify_report_counts_www_files() {
        let cpio_data = build_test_cpio(true, 5);

        // Escribir a un archivo temporal.
        let tmp_path = std::env::temp_dir().join("cordero_verify_test_www.cpio");
        std::fs::write(&tmp_path, &cpio_data).unwrap();

        let report = verify_cpio(&tmp_path).expect("verify debe tener éxito");

        assert_eq!(report.has_www_files, 5, "debe contar 5 archivos www");
        assert!(report.has_init_binary, "debe encontrar el binario");
        // Entradas: bin/, srv/, srv/www/, bin/cordero-static, init (symlink), 5 www files = 10
        assert_eq!(report.total_entries, 10, "total de entradas incorrecto");

        let _ = std::fs::remove_file(&tmp_path);
    }

    /// Sin binario: has_init_binary debe ser false.
    #[test]
    fn verify_report_no_binary() {
        let cpio_data = build_test_cpio(false, 3);
        let tmp_path = std::env::temp_dir().join("cordero_verify_test_nobinary.cpio");
        std::fs::write(&tmp_path, &cpio_data).unwrap();

        let report = verify_cpio(&tmp_path).expect("verify debe tener éxito");
        assert!(!report.has_init_binary, "no debe encontrar binario");
        assert_eq!(report.has_www_files, 3);

        let _ = std::fs::remove_file(&tmp_path);
    }

    /// Un archivo vacío debe devolver EmptyFile.
    #[test]
    fn verify_empty_file_returns_error() {
        let tmp_path = std::env::temp_dir().join("cordero_verify_test_empty.cpio");
        std::fs::write(&tmp_path, b"").unwrap();

        let result = verify_cpio(&tmp_path);
        assert!(
            matches!(result, Err(VerifyError::EmptyFile)),
            "debe devolver EmptyFile"
        );

        let _ = std::fs::remove_file(&tmp_path);
    }

    /// Un CPIO con magic incorrecto debe devolver InvalidMagic.
    #[test]
    fn verify_invalid_magic_returns_error() {
        let bad_data = b"BADMAGICBADMAGICBADMAGICBADMAGICBADMAGICBADMAGICBADMAGICBADMAGICBADMAGICBADMAGICBADMAGICBADMAGICBADMAGICBADMAGICBAD";
        let tmp_path = std::env::temp_dir().join("cordero_verify_test_badmagic.cpio");
        std::fs::write(&tmp_path, bad_data).unwrap();

        let result = verify_cpio(&tmp_path);
        assert!(
            matches!(result, Err(VerifyError::InvalidMagic { .. })),
            "debe devolver InvalidMagic"
        );

        let _ = std::fs::remove_file(&tmp_path);
    }

    /// Un CPIO comprimido con gzip debe ser verificado correctamente.
    #[test]
    fn verify_gzip_compressed_cpio() {
        let cpio_data = build_test_cpio(true, 2);

        // Comprimir con gzip.
        let mut compressed = Vec::new();
        {
            let mut gz = flate2::write::GzEncoder::new(&mut compressed, flate2::Compression::best());
            gz.write_all(&cpio_data).unwrap();
        }

        let tmp_path = std::env::temp_dir().join("cordero_verify_test_gz.cpio.gz");
        std::fs::write(&tmp_path, &compressed).unwrap();

        let report = verify_cpio(&tmp_path).expect("verify de cpio.gz debe tener éxito");
        assert!(report.has_init_binary);
        assert_eq!(report.has_www_files, 2);

        let _ = std::fs::remove_file(&tmp_path);
    }

    /// El tamaño estimado en memoria debe ser ≥ 1 MB para contenido no trivial.
    #[test]
    fn verify_estimated_memory_is_nonzero() {
        let cpio_data = build_test_cpio(true, 1);
        let tmp_path = std::env::temp_dir().join("cordero_verify_test_mem.cpio");
        std::fs::write(&tmp_path, &cpio_data).unwrap();

        let report = verify_cpio(&tmp_path).unwrap();
        assert!(
            report.estimated_memory_mb >= 1,
            "memoria estimada debe ser al menos 1 MB"
        );

        let _ = std::fs::remove_file(&tmp_path);
    }
}
