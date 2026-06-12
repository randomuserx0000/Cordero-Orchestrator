// Este software está destinado exclusivamente a investigación de seguridad autorizada
// y operaciones defensivas. Los usuarios deben tener autorización explícita antes de
// desplegarlo en cualquier sistema objetivo.

//! Generación de archivos CPIO en formato **newc** (SVR4 sin checksum).
//!
//! # Formato newc
//!
//! Cada entrada consta de:
//! 1. Header de exactamente 110 bytes ASCII hexadecimal.
//! 2. Nombre de archivo null-terminated, paddeado a múltiplo de 4 bytes
//!    (el padding se mide desde el inicio del header).
//! 3. Datos del archivo, paddeados a múltiplo de 4 bytes
//!    (el padding se mide desde el inicio del header).
//!
//! El archivo termina con una entrada especial `TRAILER!!!` con todos los
//! campos numéricos en cero.
//!
//! # Reproducibilidad
//!
//! Para garantizar salidas deterministas con las mismas entradas:
//! - `mtime` siempre es 0.
//! - `uid` y `gid` siempre son 0 (root dentro del rootfs).
//! - Los inodes se asignan secuencialmente desde 1.
//! - El orden de entradas lo determina el llamador (main.rs añade en orden fijo).
//!
//! # ADR-001: Por qué newc sin checksum
//!
//! El kernel Linux acepta tanto `070701` (newc, sin checksum) como `070702`
//! (newc con CRC32). Dado que el objetivo es reproducibilidad y no integridad
//! en tránsito (la imagen se verifica por hash antes de enviarse a Firecracker),
//! se usa `070701` para simplificar la implementación y eliminar el cómputo
//! de CRC32 por archivo.

use std::io::{self, Write};

use flate2::{write::GzEncoder, Compression};

// ---------------------------------------------------------------------------
// Constantes del formato
// ---------------------------------------------------------------------------

/// Magic number del formato newc sin checksum.
const CPIO_MAGIC: &str = "070701";

/// Nombre de la entrada terminal que cierra el archivo CPIO.
const TRAILER_NAME: &str = "TRAILER!!!";

/// Modo para archivos regulares ejecutables (rwxr-xr-x).
pub const MODE_FILE_EXEC: u32 = 0o100_755;

/// Modo para archivos regulares de solo lectura (rw-r--r--).
pub const MODE_FILE_RO: u32 = 0o100_644;

/// Modo para directorios (rwxr-xr-x).
pub const MODE_DIR: u32 = 0o040_755;

/// Modo para enlaces simbólicos (rwxrwxrwx — el kernel ignora permisos en symlinks).
pub const MODE_SYMLINK: u32 = 0o120_777;

// ---------------------------------------------------------------------------
// Tipos públicos
// ---------------------------------------------------------------------------

/// Una entrada individual dentro del archivo CPIO.
#[derive(Debug, Clone)]
pub struct CpioEntry {
    /// Ruta dentro del rootfs, **sin** barra inicial (e.g., `"bin/cordero-static"`).
    /// La barra inicial la omite el kernel al montar; conventionalmente se omite
    /// en el archivo para evitar ambigüedad.
    pub path: String,

    /// Modo Unix combinado (tipo de archivo + permisos).
    /// Usar las constantes `MODE_*` de este módulo.
    pub mode: u32,

    /// Contenido del archivo. Vacío para directorios y symlinks no-datos.
    /// Para symlinks, contiene el target como bytes UTF-8.
    pub data: Vec<u8>,

    /// Timestamp de modificación. Siempre 0 para reproducibilidad.
    pub mtime: u32,

    /// Número de inode asignado. El llamador (CpioArchive) lo asigna.
    pub(crate) inode: u32,
}

/// Archivo CPIO acumulador. Añade entradas y luego escribe el resultado.
#[derive(Debug, Default)]
pub struct CpioArchive {
    entries: Vec<CpioEntry>,
    inode_counter: u32,
}

// ---------------------------------------------------------------------------
// Implementación
// ---------------------------------------------------------------------------

impl CpioArchive {
    /// Crea un archivo CPIO vacío. El inode counter empieza en 1.
    pub fn new() -> Self {
        CpioArchive {
            entries: Vec::new(),
            inode_counter: 1,
        }
    }

    /// Agrega una entrada de directorio.
    ///
    /// # Modelo de amenaza
    /// El `path` se almacena tal cual; el llamador es responsable de no
    /// incluir componentes `..` ni rutas absolutas con `/` inicial que
    /// pudieran ser interpretadas de forma ambigua por el kernel.
    pub fn add_dir(&mut self, path: &str, mode: u32) {
        // Forzar que el tipo sea directorio aunque el llamador envíe permisos planos.
        let mode = (mode & 0o007_777) | 0o040_000;
        self.push(path, mode, Vec::new());
    }

    /// Agrega un archivo regular.
    pub fn add_file(&mut self, path: &str, mode: u32, data: Vec<u8>) {
        // Forzar tipo archivo regular.
        let mode = (mode & 0o007_777) | 0o100_000;
        self.push(path, mode, data);
    }

    /// Agrega un enlace simbólico. `target` es el destino del symlink.
    ///
    /// En CPIO newc, el contenido de un symlink **es** el path de destino
    /// almacenado en el campo de datos (no hay campo separado).
    pub fn add_symlink(&mut self, path: &str, target: &str) {
        let mode = MODE_SYMLINK;
        self.push(path, mode, target.as_bytes().to_vec());
    }

    /// Número de entradas actualmente en el archivo (sin contar TRAILER).
    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    /// Escribe el archivo CPIO comprimido con gzip al writer dado.
    ///
    /// El nivel de compresión `Best` equilibra tamaño y tiempo de compresión.
    /// Para herramientas de empaquetado que corren una sola vez esto es aceptable.
    pub fn write_compressed<W: Write>(&self, writer: W) -> io::Result<()> {
        let gz = GzEncoder::new(writer, Compression::best());
        self.write_raw(gz)
    }

    /// Escribe el archivo CPIO sin compresión. Útil para debugging.
    pub fn write_uncompressed<W: Write>(&self, writer: W) -> io::Result<()> {
        self.write_raw(writer)
    }

    // -----------------------------------------------------------------------
    // Privados
    // -----------------------------------------------------------------------

    fn push(&mut self, path: &str, mode: u32, data: Vec<u8>) {
        let inode = self.inode_counter;
        self.inode_counter += 1;
        self.entries.push(CpioEntry {
            path: path.to_owned(),
            mode,
            data,
            mtime: 0,
            inode,
        });
    }

    /// Escribe el archivo CPIO completo (todas las entradas + TRAILER) al writer.
    fn write_raw<W: Write>(&self, mut w: W) -> io::Result<()> {
        for entry in &self.entries {
            write_entry(&mut w, entry)?;
        }
        write_trailer(&mut w)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Serialización de entradas
// ---------------------------------------------------------------------------

/// Escribe una entrada CPIO (header + nombre + datos) al writer.
///
/// ## Regla de padding
///
/// El estándar newc mide el padding desde el **inicio del header** (byte 0).
/// - El nombre (incluyendo `\0`) termina en un offset que es múltiplo de 4
///   respecto al inicio del header (110 bytes).
/// - Los datos terminan en un offset que es múltiplo de 4 respecto al inicio
///   del header.
///
/// Esto equivale a:
/// - Pad tras el nombre: `(4 - ((110 + namesize) % 4)) % 4`
/// - Pad tras los datos: `(4 - (filesize % 4)) % 4`   (si filesize > 0)
fn write_entry<W: Write>(w: &mut W, entry: &CpioEntry) -> io::Result<()> {
    let name_bytes = entry.path.as_bytes();
    // +1 por el null terminator.
    let namesize: u32 = name_bytes.len() as u32 + 1;
    let filesize: u32 = entry.data.len() as u32;

    // Número de nlinks: 1 para archivos/symlinks, 2 para directorios
    // (el directorio mismo + su entrada `.`). Algunos kernels ignoran esto
    // para initramfs, pero lo incluimos para conformidad.
    let nlink: u32 = if entry.mode & 0o170_000 == 0o040_000 {
        2
    } else {
        1
    };

    // --- Header (110 bytes) ------------------------------------------------
    write_header(w, entry.inode, entry.mode, nlink, entry.mtime, filesize, namesize)?;

    // --- Nombre + null terminator ------------------------------------------
    w.write_all(name_bytes)?;
    w.write_all(b"\0")?;

    // Padding tras el nombre: (4 - ((110 + namesize) % 4)) % 4
    let name_pad = pad4_after_header(namesize);
    if name_pad > 0 {
        w.write_all(&ZEROS[..name_pad as usize])?;
    }

    // --- Datos del archivo -------------------------------------------------
    if filesize > 0 {
        w.write_all(&entry.data)?;

        // Padding tras los datos: (4 - (filesize % 4)) % 4
        let data_pad = (4 - (filesize % 4)) % 4;
        if data_pad > 0 {
            w.write_all(&ZEROS[..data_pad as usize])?;
        }
    }

    Ok(())
}

/// Escribe la entrada `TRAILER!!!` que marca el fin del archivo CPIO.
fn write_trailer<W: Write>(w: &mut W) -> io::Result<()> {
    let namesize: u32 = TRAILER_NAME.len() as u32 + 1; // "TRAILER!!!\0" = 11 bytes
    // inode=0, mode=0, nlink=1, mtime=0, filesize=0
    write_header(w, 0, 0, 1, 0, 0, namesize)?;
    w.write_all(TRAILER_NAME.as_bytes())?;
    w.write_all(b"\0")?;
    let name_pad = pad4_after_header(namesize);
    if name_pad > 0 {
        w.write_all(&ZEROS[..name_pad as usize])?;
    }
    Ok(())
}

/// Escribe los 110 bytes del header newc.
///
/// Todos los campos son números de 8 dígitos hexadecimales en mayúsculas.
/// Los campos devmajor, devminor, rdevmajor, rdevminor son 0 para archivos
/// normales (no dispositivos).
#[allow(clippy::too_many_arguments)]
fn write_header<W: Write>(
    w: &mut W,
    ino: u32,
    mode: u32,
    nlink: u32,
    mtime: u32,
    filesize: u32,
    namesize: u32,
) -> io::Result<()> {
    // 110 bytes exactos:
    // magic(6) + ino(8) + mode(8) + uid(8) + gid(8) + nlink(8) + mtime(8)
    // + filesize(8) + devmajor(8) + devminor(8) + rdevmajor(8) + rdevminor(8)
    // + namesize(8) + check(8)
    // = 6 + 13*8 = 6 + 104 = 110 ✓
    let header = format!(
        "{magic}{ino:08X}{mode:08X}{uid:08X}{gid:08X}{nlink:08X}{mtime:08X}\
         {filesize:08X}{devmajor:08X}{devminor:08X}{rdevmajor:08X}{rdevminor:08X}\
         {namesize:08X}{check:08X}",
        magic = CPIO_MAGIC,
        ino = ino,
        mode = mode,
        uid = 0u32,
        gid = 0u32,
        nlink = nlink,
        mtime = mtime,
        filesize = filesize,
        devmajor = 0u32,
        devminor = 0u32,
        rdevmajor = 0u32,
        rdevminor = 0u32,
        namesize = namesize,
        check = 0u32,
    );

    debug_assert_eq!(
        header.len(),
        110,
        "BUG: CPIO header debe ser exactamente 110 bytes, got {}",
        header.len()
    );

    w.write_all(header.as_bytes())
}

/// Calcula el padding tras el nombre, contando desde el inicio del header.
///
/// `namesize` incluye el null terminator. El header tiene 110 bytes.
/// Queremos que `(110 + namesize + padding) % 4 == 0`.
#[inline]
fn pad4_after_header(namesize: u32) -> u32 {
    (4 - ((110 + namesize) % 4)) % 4
}

/// Buffer de ceros para padding (máximo 3 bytes de padding necesarios).
static ZEROS: [u8; 4] = [0u8; 4];

// ---------------------------------------------------------------------------
// Tests unitarios
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // Deserializa los primeros 110 bytes de un buffer CPIO y devuelve el
    // namesize y filesize como enteros para facilitar assertions.
    fn parse_header(buf: &[u8]) -> (u32, u32, u32, u32) {
        assert!(buf.len() >= 110, "buffer demasiado corto para header CPIO");
        let s = std::str::from_utf8(&buf[..110]).expect("header debe ser ASCII");
        assert_eq!(&s[..6], CPIO_MAGIC, "magic incorrecto");
        let ino = u32::from_str_radix(&s[6..14], 16).unwrap();
        let mode = u32::from_str_radix(&s[14..22], 16).unwrap();
        let namesize = u32::from_str_radix(&s[94..102], 16).unwrap();
        let filesize = u32::from_str_radix(&s[54..62], 16).unwrap();
        (ino, mode, namesize, filesize)
    }

    /// Un archivo CPIO vacío (sin entradas) solo debe contener el TRAILER.
    #[test]
    fn cpio_empty_archive_has_trailer() {
        let mut buf = Vec::new();
        let archive = CpioArchive::new();
        archive.write_uncompressed(&mut buf).unwrap();

        // El TRAILER tiene namesize = len("TRAILER!!!\0") = 11
        let (ino, _mode, namesize, filesize) = parse_header(&buf);
        assert_eq!(ino, 0, "TRAILER inode debe ser 0");
        assert_eq!(namesize, 11, "namesize de TRAILER debe ser 11");
        assert_eq!(filesize, 0, "TRAILER filesize debe ser 0");

        // Verificar que el nombre es "TRAILER!!!\0"
        let name_start = 110usize;
        assert_eq!(
            &buf[name_start..name_start + 10],
            b"TRAILER!!!",
            "nombre TRAILER incorrecto"
        );
        assert_eq!(buf[name_start + 10], 0, "null terminator ausente en TRAILER");
    }

    /// Agregar un archivo y verificar que los bytes del header y datos son correctos.
    #[test]
    fn cpio_file_entry_roundtrip() {
        let mut archive = CpioArchive::new();
        let content = b"hello world".to_vec();
        archive.add_file("test.txt", MODE_FILE_RO, content.clone());

        let mut buf = Vec::new();
        archive.write_uncompressed(&mut buf).unwrap();

        let (ino, mode, namesize, filesize) = parse_header(&buf);
        assert_eq!(ino, 1, "primer inode debe ser 1");
        // add_file fuerza tipo archivo regular: mode & 0o170000 == 0o100000
        assert_eq!(mode & 0o170_000, 0o100_000, "tipo debe ser archivo regular");
        assert_eq!(
            namesize,
            "test.txt\0".len() as u32,
            "namesize incorrecto"
        );
        assert_eq!(filesize, content.len() as u32, "filesize incorrecto");

        // Localizar datos: header(110) + nombre+\0(namesize) + padding
        let name_pad = pad4_after_header(namesize) as usize;
        let data_offset = 110 + namesize as usize + name_pad;
        assert_eq!(
            &buf[data_offset..data_offset + content.len()],
            content.as_slice(),
            "datos del archivo incorrectos"
        );
    }

    /// Los directorios deben tener filesize=0.
    #[test]
    fn cpio_dir_entry_has_zero_size() {
        let mut archive = CpioArchive::new();
        archive.add_dir("some/dir", MODE_DIR);

        let mut buf = Vec::new();
        archive.write_uncompressed(&mut buf).unwrap();

        let (_ino, mode, _namesize, filesize) = parse_header(&buf);
        assert_eq!(filesize, 0, "directorios deben tener filesize=0");
        assert_eq!(
            mode & 0o170_000,
            0o040_000,
            "tipo debe ser directorio"
        );
    }

    /// Verificar que la alineación a 4 bytes es correcta.
    ///
    /// Regla: (header_start + 110 + namesize + name_pad) debe ser múltiplo de 4.
    /// Equivalente: (110 + namesize + name_pad) % 4 == 0.
    #[test]
    fn cpio_padding_is_correct() {
        // Probar con varios nombres de distinta longitud para cubrir todos
        // los residuos mod 4.
        for name in &["a", "ab", "abc", "abcd", "abcde", "bin/cordero-static"] {
            let mut archive = CpioArchive::new();
            archive.add_file(name, MODE_FILE_RO, b"x".to_vec());

            let mut buf = Vec::new();
            archive.write_uncompressed(&mut buf).unwrap();

            let namesize = name.len() as u32 + 1; // +1 por \0
            let name_pad = pad4_after_header(namesize) as usize;
            let after_name = 110 + namesize as usize + name_pad;

            assert_eq!(
                after_name % 4,
                0,
                "alineación tras nombre incorrecta para '{}'",
                name
            );

            // El offset donde comienzan los datos debe ser múltiplo de 4.
            assert_eq!(
                after_name % 4,
                0,
                "datos no alineados a 4 bytes para '{}'",
                name
            );
        }
    }

    /// Los inodes deben ser únicos y asignados secuencialmente desde 1.
    #[test]
    fn cpio_inode_increments() {
        let mut archive = CpioArchive::new();
        archive.add_dir("a", MODE_DIR);
        archive.add_file("a/b.txt", MODE_FILE_RO, b"data".to_vec());
        archive.add_file("a/c.txt", MODE_FILE_RO, b"more".to_vec());

        // Verificar inodes asignados en el vector interno.
        assert_eq!(archive.entries[0].inode, 1);
        assert_eq!(archive.entries[1].inode, 2);
        assert_eq!(archive.entries[2].inode, 3);

        // Verificar que el siguiente inode disponible es 4.
        assert_eq!(archive.inode_counter, 4);
    }

    /// Los symlinks deben tener mode 0o120777 y el target en los datos.
    #[test]
    fn symlink_entry_has_correct_mode() {
        let mut archive = CpioArchive::new();
        archive.add_symlink("init", "/bin/cordero-static");

        let mut buf = Vec::new();
        archive.write_uncompressed(&mut buf).unwrap();

        let (_ino, mode, namesize, filesize) = parse_header(&buf);
        assert_eq!(mode, MODE_SYMLINK, "modo de symlink incorrecto");
        assert_eq!(namesize, "init\0".len() as u32, "namesize de symlink incorrecto");

        // El target debe estar en los datos.
        let name_pad = pad4_after_header(namesize) as usize;
        let data_offset = 110 + namesize as usize + name_pad;
        let target = b"/bin/cordero-static";
        assert_eq!(filesize, target.len() as u32, "filesize debe ser len(target)");
        assert_eq!(
            &buf[data_offset..data_offset + target.len()],
            target,
            "target del symlink incorrecto"
        );
    }

    /// Verificar que el header tiene exactamente 110 bytes.
    #[test]
    fn cpio_header_is_110_bytes() {
        let mut buf = Vec::new();
        // Escribir solo el trailer, que usa write_header internamente.
        let archive = CpioArchive::new();
        archive.write_uncompressed(&mut buf).unwrap();
        // Los primeros 110 bytes deben ser ASCII.
        assert!(buf.len() >= 110);
        assert!(buf[..110].iter().all(|b| b.is_ascii()),
            "header debe ser ASCII puro");
    }
}
