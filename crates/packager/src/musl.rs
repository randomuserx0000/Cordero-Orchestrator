// Este software está destinado exclusivamente a investigación de seguridad autorizada
// y operaciones defensivas. Los usuarios deben tener autorización explícita antes de
// desplegarlo en cualquier sistema objetivo.

//! Detección de binarios estáticos y localización de `cordero-static`.
//!
//! # Por qué leer ELF directamente
//!
//! En lugar de ejecutar `ldd` o `file`, este módulo lee los program headers
//! ELF directamente. Esto permite:
//! - Operar sin herramientas externas (compatible con entornos mínimos).
//! - No ejecutar el binario analizado (principio de mínimo privilegio).
//! - Funcionar dentro del pipeline de CI sin dependencias del sistema.
//!
//! # Modelo de amenaza (STRIDE)
//!
//! | Amenaza | Mitigación |
//! |---------|-----------|
//! | Binario malformado causa panic | Verificaciones de bounds en cada lectura |
//! | Path traversal en `workspace_root` | Solo concatenamos sub-paths conocidos |
//! | Binario dinámico accidentalmente empaquetado | Warn explícito al usuario |
//!
//! # Detección de binario estático
//!
//! Un binario ELF es estático si **no tiene** el program header `PT_INTERP`
//! (tipo 0x03). `PT_INTERP` indica el path del dynamic linker (e.g., `/lib/ld-linux.so`).
//! Si no existe dicho segmento, el kernel carga el binario sin linker dinámico.

use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// Constantes ELF
// ---------------------------------------------------------------------------

/// Magic bytes de todo archivo ELF: `\x7fELF`.
const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];

/// Índice del byte que indica la clase ELF (32-bit vs 64-bit).
const EI_CLASS: usize = 4;

/// Clase ELF 32-bit.
const ELFCLASS32: u8 = 1;

/// Clase ELF 64-bit.
const ELFCLASS64: u8 = 2;

/// Tipo de program header para el intérprete dinámico.
const PT_INTERP: u32 = 3;

// ---------------------------------------------------------------------------
// API pública
// ---------------------------------------------------------------------------

/// Devuelve `true` si el binario en `path` es un ELF estático (sin `PT_INTERP`).
///
/// Devuelve `false` si:
/// - El archivo no existe o no se puede leer.
/// - No es un ELF válido.
/// - Contiene un program header `PT_INTERP` (linker dinámico).
///
/// # Seguridad
///
/// No ejecuta el binario. Solo lee bytes. Todas las operaciones de lectura
/// verifican bounds antes de acceder para evitar pánicos por inputs malformados.
pub fn detect_musl_binary(path: &Path) -> bool {
    match std::fs::read(path) {
        Ok(bytes) => is_static_elf(&bytes),
        Err(_) => false,
    }
}

/// Busca el binario `cordero-static` compilado para musl dentro del workspace.
///
/// Comprueba en orden:
/// 1. `target/x86_64-unknown-linux-musl/release/cordero-static`
/// 2. `target/release/cordero-static`
///
/// Devuelve el primer path que existe y es un archivo regular.
/// Devuelve `None` si ninguno existe.
pub fn find_cordero_static_binary(workspace_root: &Path) -> Option<PathBuf> {
    let candidates = [
        workspace_root
            .join("target")
            .join("x86_64-unknown-linux-musl")
            .join("release")
            .join("cordero-static"),
        workspace_root
            .join("target")
            .join("release")
            .join("cordero-static"),
    ];

    for candidate in &candidates {
        if candidate.is_file() {
            return Some(candidate.clone());
        }
    }

    None
}

// ---------------------------------------------------------------------------
// Lógica interna de parseo ELF
// ---------------------------------------------------------------------------

/// Verifica si `bytes` corresponde a un ELF estático (sin `PT_INTERP`).
fn is_static_elf(bytes: &[u8]) -> bool {
    // Mínimo: 16 bytes de e_ident.
    if bytes.len() < 16 {
        return false;
    }

    // Verificar magic.
    if bytes[..4] != ELF_MAGIC {
        return false;
    }

    match bytes[EI_CLASS] {
        ELFCLASS64 => !has_interp_64(bytes),
        ELFCLASS32 => !has_interp_32(bytes),
        _ => false, // Clase desconocida: conservadora, reportar como no-estático.
    }
}

// ---------------------------------------------------------------------------
// ELF64
// ---------------------------------------------------------------------------

/// Devuelve `true` si el ELF 64-bit tiene un program header `PT_INTERP`.
fn has_interp_64(bytes: &[u8]) -> bool {
    // ELF64 header: 64 bytes mínimo.
    if bytes.len() < 64 {
        return false;
    }

    // e_phoff (offset de la tabla de program headers): bytes 32..40 (u64 LE).
    let e_phoff = read_u64_le(bytes, 32);

    // e_phentsize (tamaño de cada entry): bytes 54..56 (u16 LE).
    let e_phentsize = read_u16_le(bytes, 54) as usize;

    // e_phnum (número de entries): bytes 56..58 (u16 LE).
    let e_phnum = read_u16_le(bytes, 56) as usize;

    if e_phentsize == 0 || e_phnum == 0 || e_phoff == 0 {
        return false;
    }

    let base = e_phoff as usize;

    for i in 0..e_phnum {
        let entry_offset = match base.checked_add(i.checked_mul(e_phentsize).unwrap_or(usize::MAX))
        {
            Some(o) => o,
            None => return false,
        };

        // Cada Phdr64 tiene p_type en los primeros 4 bytes.
        if entry_offset + 4 > bytes.len() {
            return false;
        }

        let p_type = read_u32_le(bytes, entry_offset);
        if p_type == PT_INTERP {
            return true;
        }
    }

    false
}

// ---------------------------------------------------------------------------
// ELF32
// ---------------------------------------------------------------------------

/// Devuelve `true` si el ELF 32-bit tiene un program header `PT_INTERP`.
fn has_interp_32(bytes: &[u8]) -> bool {
    // ELF32 header: 52 bytes mínimo.
    if bytes.len() < 52 {
        return false;
    }

    // e_phoff: bytes 28..32 (u32 LE).
    let e_phoff = read_u32_le(bytes, 28) as usize;

    // e_phentsize: bytes 42..44 (u16 LE).
    let e_phentsize = read_u16_le(bytes, 42) as usize;

    // e_phnum: bytes 44..46 (u16 LE).
    let e_phnum = read_u16_le(bytes, 44) as usize;

    if e_phentsize == 0 || e_phnum == 0 || e_phoff == 0 {
        return false;
    }

    for i in 0..e_phnum {
        let entry_offset = match e_phoff
            .checked_add(i.checked_mul(e_phentsize).unwrap_or(usize::MAX))
        {
            Some(o) => o,
            None => return false,
        };

        if entry_offset + 4 > bytes.len() {
            return false;
        }

        let p_type = read_u32_le(bytes, entry_offset);
        if p_type == PT_INTERP {
            return true;
        }
    }

    false
}

// ---------------------------------------------------------------------------
// Helpers de lectura de enteros (little-endian, sin unsafe)
// ---------------------------------------------------------------------------

#[inline]
fn read_u16_le(bytes: &[u8], offset: usize) -> u16 {
    if offset + 2 > bytes.len() {
        return 0;
    }
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

#[inline]
fn read_u32_le(bytes: &[u8], offset: usize) -> u32 {
    if offset + 4 > bytes.len() {
        return 0;
    }
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

#[inline]
fn read_u64_le(bytes: &[u8], offset: usize) -> u64 {
    if offset + 8 > bytes.len() {
        return 0;
    }
    u64::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Construye un ELF64 mínimo con o sin PT_INTERP.
    fn build_elf64(with_interp: bool) -> Vec<u8> {
        // e_ident (16 bytes) + resto del header ELF64 (48 bytes) = 64 bytes
        // Seguido de un program header Phdr64 (56 bytes)
        let phentsize: u16 = 56;
        let phnum: u16 = 1;
        // Program headers comienzan justo después del header ELF (offset 64).
        let phoff: u64 = 64;

        let p_type: u32 = if with_interp { PT_INTERP } else { 1 /* PT_LOAD */ };

        let mut elf = vec![0u8; 64 + 56]; // header + 1 phdr

        // e_ident
        elf[0..4].copy_from_slice(&ELF_MAGIC);
        elf[EI_CLASS] = ELFCLASS64;
        // Little-endian (EI_DATA = 5, índice 5)
        elf[5] = 1; // ELFDATA2LSB

        // e_phoff: offset 32, 8 bytes LE
        elf[32..40].copy_from_slice(&phoff.to_le_bytes());
        // e_phentsize: offset 54, 2 bytes LE
        elf[54..56].copy_from_slice(&phentsize.to_le_bytes());
        // e_phnum: offset 56, 2 bytes LE
        elf[56..58].copy_from_slice(&phnum.to_le_bytes());

        // Program header: p_type en los primeros 4 bytes del entry (offset 64)
        elf[64..68].copy_from_slice(&p_type.to_le_bytes());

        elf
    }

    /// Un binario ELF64 dinámico (con PT_INTERP) debe ser rechazado.
    #[test]
    fn detect_static_binary_rejects_dynamic() {
        let dynamic_elf = build_elf64(true);
        assert!(
            !is_static_elf(&dynamic_elf),
            "binario dinámico debe devolver false"
        );
    }

    /// Un binario ELF64 estático (sin PT_INTERP) debe ser aceptado.
    #[test]
    fn detect_static_binary_accepts_static() {
        let static_elf = build_elf64(false);
        assert!(
            is_static_elf(&static_elf),
            "binario estático debe devolver true"
        );
    }

    /// Un buffer vacío no debe causar pánico; devuelve false.
    #[test]
    fn detect_empty_bytes_is_not_elf() {
        assert!(!is_static_elf(&[]));
        assert!(!is_static_elf(&[0u8; 4]));
        assert!(!is_static_elf(b"\x7fELF")); // magic correcto pero header incompleto
    }

    /// Bytes con magic incorrecto devuelven false.
    #[test]
    fn detect_non_elf_magic_is_rejected() {
        let not_elf = b"#!/bin/sh\necho hello\n";
        assert!(!is_static_elf(not_elf));
    }

    /// `detect_musl_binary` devuelve false para un path inexistente.
    #[test]
    fn detect_musl_binary_missing_path() {
        let p = Path::new("/tmp/nonexistent_cordero_test_binary_xyz");
        assert!(!detect_musl_binary(p));
    }

    /// `find_cordero_static_binary` devuelve None en un workspace vacío.
    #[test]
    fn find_binary_returns_none_in_empty_workspace() {
        let tmp = std::env::temp_dir().join("cordero_empty_ws_test");
        // No creamos el directorio target/ → None esperado.
        assert!(find_cordero_static_binary(&tmp).is_none());
    }
}
