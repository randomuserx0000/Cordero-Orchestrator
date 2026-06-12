//! Configuración del servidor estático.
//!
//! Toda la configuración se lee de variables de entorno para simplificar
//! el arranque en entornos unikernel donde no hay sistema de archivos de
//! configuración ni flags de línea de comandos complejos.
//!
//! # Variables de entorno
//!
//! | Variable          | Por defecto    | Descripción                              |
//! |-------------------|----------------|------------------------------------------|
//! | `STATIC_BIND`     | `0.0.0.0:8080` | Dirección y puerto de escucha            |
//! | `STATIC_ROOT`     | `/srv/www`     | Directorio raíz de archivos estáticos    |
//! | `STATIC_INDEX`    | `index.html`   | Nombre del archivo índice de directorio  |
//! | `STATIC_MAX_SIZE` | `52428800`     | Tamaño máximo de archivo en bytes (50MiB)|
//!
//! # Modelo de amenazas (STRIDE — configuración)
//!
//! - **Tampering**: los valores de entorno provienen del proceso padre (VMM de
//!   Firecracker). Si el VMM está comprometido, la configuración puede ser
//!   alterada. Mitigación: verificar `root_dir` en `main.rs` antes de servir.
//! - **Information disclosure**: un `STATIC_ROOT` mal configurado podría
//!   exponer el rootfs completo. Mitigación: la sanitización de paths en
//!   `security.rs` es la última línea de defensa, independiente de este valor.
//! - **Denial of service**: `STATIC_MAX_SIZE` previene que un archivo enorme
//!   consuma toda la RAM del unikernel al ser leído en memoria.
//!
//! # Modos de fallo
//!
//! | Error                          | Comportamiento        | Implicación de seguridad        |
//! |--------------------------------|-----------------------|---------------------------------|
//! | `STATIC_BIND` malformado       | panic en arranque     | Fail-closed: no arranca         |
//! | `STATIC_MAX_SIZE` no numérico  | panic en arranque     | Fail-closed: no arranca         |
//! | `STATIC_ROOT` no existe        | panic en `main.rs`    | Fail-closed: no arranca         |
//! | `STATIC_MAX_SIZE` = 0          | rechaza todos los arch| Seguro pero inútil — advertencia|

// Este software está destinado exclusivamente a investigación de seguridad autorizada
// y operaciones defensivas. Los usuarios deben tener autorización explícita antes de
// desplegarlo en cualquier sistema objetivo.

use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;

/// Tamaño máximo por defecto: 50 MiB.
///
/// En un unikernel con 128 MiB de RAM, un archivo de 50 MiB ya es límite razonable.
/// Permite margen para la pila de tokio y buffers de red.
const DEFAULT_MAX_FILE_SIZE: u64 = 50 * 1024 * 1024;

/// Dirección de bind por defecto — todas las interfaces, puerto 8080.
const DEFAULT_BIND: &str = "0.0.0.0:8080";

/// Directorio raíz por defecto — convención para unikernels con initramfs.
const DEFAULT_ROOT: &str = "/srv/www";

/// Archivo índice por defecto para rutas de directorio.
const DEFAULT_INDEX: &str = "index.html";

/// Configuración completa del servidor.
///
/// Todos los campos son de solo lectura después de la construcción.
/// Se envuelve en `Arc<Config>` para compartirse entre tareas de tokio.
#[derive(Debug)]
pub struct Config {
    /// Dirección de bind del listener TCP.
    pub bind_addr: SocketAddr,

    /// Directorio raíz desde el que se sirven los archivos.
    ///
    /// Este path debe existir y ser un directorio en el momento del arranque.
    /// En `main.rs` se verifica antes de iniciar el listener.
    pub root_dir: PathBuf,

    /// Nombre del archivo índice para rutas de directorio.
    ///
    /// Solo el nombre base — sin componentes de path.
    /// Ejemplo: `"index.html"`, nunca `"../index.html"`.
    pub index_file: String,

    /// Tamaño máximo de archivo que el servidor acepta servir, en bytes.
    ///
    /// Archivos más grandes reciben respuesta 413 Content Too Large.
    /// Previene el agotamiento de RAM del unikernel por archivos grandes.
    pub max_file_size: u64,
}

impl Config {
    /// Construye la configuración leyendo variables de entorno.
    ///
    /// # Panics
    ///
    /// - Si `STATIC_BIND` no es un `SocketAddr` válido.
    /// - Si `STATIC_MAX_SIZE` no es un entero sin signo válido.
    ///
    /// El panic en arranque es intencional: fail-closed. Un servidor mal
    /// configurado que arranca en silencio es más peligroso que uno que falla.
    pub fn from_env() -> Self {
        let bind_str = env::var("STATIC_BIND").unwrap_or_else(|_| DEFAULT_BIND.to_owned());

        let bind_addr: SocketAddr = bind_str.parse().unwrap_or_else(|e| {
            panic!(
                "[ERROR] STATIC_BIND='{}' no es una dirección válida: {}",
                bind_str, e
            )
        });

        let root_dir = PathBuf::from(
            env::var("STATIC_ROOT").unwrap_or_else(|_| DEFAULT_ROOT.to_owned()),
        );

        let index_file = env::var("STATIC_INDEX").unwrap_or_else(|_| DEFAULT_INDEX.to_owned());

        // Validar que index_file no contenga componentes de path peligrosos.
        // Un index_file con '..' o '/' se rechaza en tiempo de configuración.
        if index_file.contains('/') || index_file.contains("..") || index_file.contains('\0') {
            panic!(
                "[ERROR] STATIC_INDEX='{}' contiene caracteres de path no permitidos",
                index_file
            );
        }

        let max_file_size = match env::var("STATIC_MAX_SIZE") {
            Ok(val) => val.parse::<u64>().unwrap_or_else(|e| {
                panic!(
                    "[ERROR] STATIC_MAX_SIZE='{}' no es un entero válido: {}",
                    val, e
                )
            }),
            Err(_) => DEFAULT_MAX_FILE_SIZE,
        };

        if max_file_size == 0 {
            // No es un error fatal pero es operativamente inútil — advertir.
            eprintln!("[WARN] STATIC_MAX_SIZE=0: el servidor rechazará todos los archivos");
        }

        Self {
            bind_addr,
            root_dir,
            index_file,
            max_file_size,
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::sync::Mutex;

    // Mutex global para serializar todos los tests que manipulan variables de entorno.
    //
    // Los tests de Rust se ejecutan en paralelo en el mismo proceso. Las variables
    // de entorno son estado global del proceso — sin serialización, un test puede
    // leer vars que otro test acaba de modificar. Este mutex garantiza que solo un
    // test de configuración se ejecute a la vez.
    //
    // Nota de seguridad: usar `Mutex::new(())` (sin `unwrap()` en el lock) para
    // que un panic en un test no envenene el mutex y bloquee los siguientes tests.
    static ENV_MUTEX: Mutex<()> = Mutex::new(());

    /// Helper para aislar variables de entorno entre tests.
    /// Debe llamarse con el lock del ENV_MUTEX ya adquirido.
    fn clear_env() {
        env::remove_var("STATIC_BIND");
        env::remove_var("STATIC_ROOT");
        env::remove_var("STATIC_INDEX");
        env::remove_var("STATIC_MAX_SIZE");
    }

    #[test]
    fn default_config_values() {
        // `lock()` puede retornar Err si otro test hizo panic con el lock.
        // Usamos `unwrap_or_else` para recuperar el guard de todas formas.
        let _guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        clear_env();

        let cfg = Config::from_env();

        assert_eq!(cfg.bind_addr.to_string(), DEFAULT_BIND);
        assert_eq!(cfg.root_dir, PathBuf::from(DEFAULT_ROOT));
        assert_eq!(cfg.index_file, DEFAULT_INDEX);
        assert_eq!(cfg.max_file_size, DEFAULT_MAX_FILE_SIZE);
    }

    #[test]
    fn config_from_env_custom_values() {
        let _guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        clear_env();

        env::set_var("STATIC_BIND", "127.0.0.1:9090");
        env::set_var("STATIC_ROOT", "/tmp/www");
        env::set_var("STATIC_INDEX", "home.html");
        env::set_var("STATIC_MAX_SIZE", "1048576");

        let cfg = Config::from_env();

        assert_eq!(cfg.bind_addr.to_string(), "127.0.0.1:9090");
        assert_eq!(cfg.root_dir, PathBuf::from("/tmp/www"));
        assert_eq!(cfg.index_file, "home.html");
        assert_eq!(cfg.max_file_size, 1_048_576);

        clear_env();
    }

    #[test]
    #[should_panic(expected = "no es una dirección válida")]
    fn invalid_bind_panics() {
        let _guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        clear_env();
        env::set_var("STATIC_BIND", "not-an-address");
        let _ = Config::from_env();
    }

    #[test]
    #[should_panic(expected = "no es un entero válido")]
    fn invalid_max_size_panics() {
        let _guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        clear_env();
        env::set_var("STATIC_MAX_SIZE", "cincuenta");
        let _ = Config::from_env();
    }

    #[test]
    #[should_panic(expected = "caracteres de path no permitidos")]
    fn index_with_dotdot_panics() {
        let _guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        clear_env();
        env::set_var("STATIC_INDEX", "../secret");
        let _ = Config::from_env();
    }

    #[test]
    #[should_panic(expected = "caracteres de path no permitidos")]
    fn index_with_slash_panics() {
        let _guard = ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        clear_env();
        env::set_var("STATIC_INDEX", "subdir/index.html");
        let _ = Config::from_env();
    }
}
