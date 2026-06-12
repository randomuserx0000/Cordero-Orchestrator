//! Tabla de rutas hostname → backend — thread-safe y dinámica.
//!
//! El router es la estructura central que mapea nombres de host (tal como
//! aparecen en el header `Host` HTTP) a direcciones de microVMs Firecracker.
//!
//! # Resolución de hostname
//!
//! El lookup sigue este orden de prioridad:
//!
//! 1. **Exacto**: `api.example.com` → backend directo.
//! 2. **Wildcard**: `*.example.com` → coincide con cualquier subdominio de un nivel.
//!
//! # Concurrencia
//!
//! `RwLock<HashMap>` — múltiples lectores concurrentes (requests en vuelo),
//! un solo escritor a la vez (orchestrator añade/elimina microVMs).
//!
//! # Persistencia
//!
//! Al arrancar, `load_from_file` restaura las rutas desde disco.
//! Tras cada `add_route` / `remove_route`, `persist_to_file` escribe
//! atomicamente (write to temp + rename) para evitar corrupción parcial.
//!
//! # Modelo de amenazas STRIDE — router
//!
//! | Categoría   | Vector                                    | Mitigación                                  |
//! |-------------|-------------------------------------------|---------------------------------------------|
//! | Spoofing    | Header `Host` forjado → ruta incorrecta   | Solo se resuelve, no se autentica aquí      |
//! | Tampering   | routes.json manipulado en disco           | Validación al cargar; rutas invalidas skip  |
//! | DoS         | Millones de rutas vía socket de control   | Sin límite explícito — TODO: cap en 10_000  |
//! | Info Disc.  | `list_routes` expone IPs internas         | Solo accesible por Unix socket (root/proxy) |
//! | EoP         | Hostname con `../` para path traversal   | Hostname se usa como clave string — no path |

// Este software está destinado exclusivamente a investigación de seguridad autorizada
// y operaciones defensivas. Los usuarios deben tener autorización explícita antes de
// desplegarlo en cualquier sistema objetivo.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, RwLock};
use tracing::{error, info, warn};
use uuid::Uuid;

/// Límite máximo de rutas registradas simultáneamente.
/// Previene DoS por crecimiento ilimitado de la tabla.
const MAX_ROUTES: usize = 10_000;

/// Backend al que se forwardea el tráfico de un hostname.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Backend {
    /// Dirección IP:puerto de la microVM (e.g., `192.168.100.10:8080`).
    pub addr: SocketAddr,
    /// ID de la instancia en el orchestrator — para correlación de logs.
    pub instance_id: Uuid,
}

/// Representación serializable de la tabla completa de rutas.
/// Se usa para persistir a disco y restaurar al arrancar.
#[derive(Debug, Serialize, Deserialize, Default)]
struct RoutesFile {
    routes: HashMap<String, Backend>,
}

/// Tabla de rutas thread-safe y dinámica.
///
/// Clonable — cada clon comparte el mismo estado interno via `Arc`.
#[derive(Debug, Clone)]
pub struct Router {
    routes: Arc<RwLock<HashMap<String, Backend>>>,
}

impl Router {
    /// Crea un router vacío.
    pub fn new() -> Self {
        Self {
            routes: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Registra una nueva ruta hostname → backend.
    ///
    /// Si ya existe una ruta para ese hostname, la reemplaza.
    ///
    /// # Validación de hostname
    ///
    /// Solo caracteres válidos en nombres DNS: alfanumérico, guión, punto, wildcard.
    /// Rechaza cualquier hostname que no pase la validación — fail-closed.
    pub fn add_route(&self, hostname: &str, backend: Backend) -> Result<(), RouterError> {
        validate_hostname(hostname)?;

        let mut routes = self.routes.write().map_err(|_| RouterError::LockPoisoned)?;

        if routes.len() >= MAX_ROUTES && !routes.contains_key(hostname) {
            return Err(RouterError::RouteLimitExceeded);
        }

        info!(hostname = hostname, addr = %backend.addr, instance_id = %backend.instance_id, "ruta registrada");
        routes.insert(hostname.to_string(), backend);
        Ok(())
    }

    /// Elimina la ruta para el hostname dado.
    ///
    /// Si el hostname no existe, no hace nada (operación idempotente).
    pub fn remove_route(&self, hostname: &str) -> Result<(), RouterError> {
        let mut routes = self.routes.write().map_err(|_| RouterError::LockPoisoned)?;
        let removed = routes.remove(hostname);
        if removed.is_some() {
            info!(hostname = hostname, "ruta eliminada");
        } else {
            warn!(hostname = hostname, "remove_route: hostname no encontrado");
        }
        Ok(())
    }

    /// Resuelve un hostname a su backend.
    ///
    /// Lookup exacto primero; si no hay coincidencia, intenta wildcard
    /// `*.parent.domain` para el primer nivel de subdominio.
    ///
    /// Devuelve `None` si no hay ruta registrada.
    pub fn resolve(&self, hostname: &str) -> Option<Backend> {
        let routes = self.routes.read().ok()?;

        // 1. Lookup exacto — O(1).
        if let Some(backend) = routes.get(hostname) {
            return Some(backend.clone());
        }

        // 2. Wildcard — `*.parent.com` para `sub.parent.com`.
        //    Solo un nivel de wildcard, sin recursión.
        if let Some(dot_pos) = hostname.find('.') {
            let wildcard_key = format!("*{}", &hostname[dot_pos..]);
            if let Some(backend) = routes.get(&wildcard_key) {
                return Some(backend.clone());
            }
        }

        None
    }

    /// Devuelve una copia de todas las rutas activas.
    pub fn list_routes(&self) -> HashMap<String, Backend> {
        self.routes
            .read()
            .map(|r| r.clone())
            .unwrap_or_default()
    }

    /// Carga rutas desde el archivo de persistencia.
    ///
    /// Errores en rutas individuales son logueados y omitidos — el router
    /// arranca con las rutas válidas disponibles (fail-partial-open).
    pub fn load_from_file(&self, path: &Path) -> Result<usize, RouterError> {
        if !path.exists() {
            info!(path = %path.display(), "routes_file no existe — arrancando con tabla vacía");
            return Ok(0);
        }

        let content = std::fs::read_to_string(path).map_err(|e| RouterError::Io(e.to_string()))?;

        let file: RoutesFile =
            serde_json::from_str(&content).map_err(|e| RouterError::ParseError(e.to_string()))?;

        let mut loaded = 0usize;
        for (hostname, backend) in file.routes {
            match self.add_route(&hostname, backend) {
                Ok(()) => loaded += 1,
                Err(e) => warn!(hostname = hostname, error = %e, "ruta inválida al cargar — omitida"),
            }
        }

        info!(loaded = loaded, path = %path.display(), "rutas cargadas desde disco");
        Ok(loaded)
    }

    /// Persiste las rutas actuales al archivo de forma atómica.
    ///
    /// Escribe a un archivo temporal en el mismo directorio y luego
    /// hace `rename` — esto garantiza que el lector siempre ve un archivo
    /// completo, nunca un estado intermedio.
    pub fn persist_to_file(&self, path: &Path) -> Result<(), RouterError> {
        let routes = self.routes.read().map_err(|_| RouterError::LockPoisoned)?;

        let file = RoutesFile {
            routes: routes.clone(),
        };

        let content =
            serde_json::to_string_pretty(&file).map_err(|e| RouterError::ParseError(e.to_string()))?;

        // Crear directorio padre si no existe.
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| RouterError::Io(e.to_string()))?;
        }

        // Escritura atómica: temp file + rename.
        let tmp_path = path.with_extension("json.tmp");
        std::fs::write(&tmp_path, content).map_err(|e| RouterError::Io(e.to_string()))?;
        std::fs::rename(&tmp_path, path).map_err(|e| RouterError::Io(e.to_string()))?;

        Ok(())
    }
}

impl Default for Router {
    fn default() -> Self {
        Self::new()
    }
}

/// Errores del subsistema de routing.
#[derive(Debug, thiserror::Error)]
pub enum RouterError {
    #[error("hostname inválido: {0}")]
    InvalidHostname(String),
    #[error("error de I/O: {0}")]
    Io(String),
    #[error("error de parseo de rutas: {0}")]
    ParseError(String),
    #[error("el RwLock está envenenado — estado interno corrupto")]
    LockPoisoned,
    #[error("límite de rutas alcanzado ({MAX_ROUTES}) — rechazada")]
    RouteLimitExceeded,
}

/// Valida que un hostname solo contenga caracteres válidos en DNS.
///
/// Acepta:
/// - Etiquetas alfanuméricas y guiones (RFC 1123).
/// - Puntos como separadores.
/// - Prefijo `*` para wildcards (solo `*.something.com`).
///
/// Rechaza:
/// - Cadenas vacías.
/// - Hostnames con más de 253 caracteres (límite DNS).
/// - Etiquetas individuales con más de 63 caracteres.
/// - Caracteres fuera del conjunto permitido.
/// - Wildcards en posición que no sea el primer label.
fn validate_hostname(hostname: &str) -> Result<(), RouterError> {
    if hostname.is_empty() {
        return Err(RouterError::InvalidHostname("vacío".to_string()));
    }

    if hostname.len() > 253 {
        return Err(RouterError::InvalidHostname(format!(
            "demasiado largo ({} chars, máx 253)",
            hostname.len()
        )));
    }

    // Manejar wildcard: solo en el primer label.
    let effective = if hostname.starts_with("*.") {
        &hostname[2..]
    } else {
        hostname
    };

    // Verificar que no haya otro '*' después del prefijo.
    if effective.contains('*') {
        return Err(RouterError::InvalidHostname(
            "wildcard solo permitido como prefijo '*.'".to_string(),
        ));
    }

    for label in effective.split('.') {
        if label.is_empty() {
            return Err(RouterError::InvalidHostname(
                "etiqueta DNS vacía (punto doble o trailing dot)".to_string(),
            ));
        }
        if label.len() > 63 {
            return Err(RouterError::InvalidHostname(format!(
                "etiqueta '{}' demasiado larga ({} chars, máx 63)",
                label,
                label.len()
            )));
        }
        // Solo alfanumérico y guión; no puede empezar ni terminar con guión.
        if label.starts_with('-') || label.ends_with('-') {
            return Err(RouterError::InvalidHostname(format!(
                "etiqueta '{}' empieza o termina con guión",
                label
            )));
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(RouterError::InvalidHostname(format!(
                "etiqueta '{}' contiene caracteres inválidos",
                label
            )));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    fn make_backend(addr: &str) -> Backend {
        Backend {
            addr: addr.parse::<SocketAddr>().unwrap(),
            instance_id: Uuid::new_v4(),
        }
    }

    #[test]
    fn router_add_and_resolve() {
        let router = Router::new();
        let backend = make_backend("192.168.100.10:8080");
        router.add_route("api.example.com", backend.clone()).unwrap();

        let resolved = router.resolve("api.example.com");
        assert!(resolved.is_some());
        assert_eq!(resolved.unwrap().addr, backend.addr);
    }

    #[test]
    fn router_remove_route() {
        let router = Router::new();
        router
            .add_route("app.example.com", make_backend("10.0.0.1:80"))
            .unwrap();
        router.remove_route("app.example.com").unwrap();

        assert!(router.resolve("app.example.com").is_none());
    }

    #[test]
    fn router_unknown_hostname_returns_none() {
        let router = Router::new();
        assert!(router.resolve("nonexistent.example.com").is_none());
    }

    #[test]
    fn router_wildcard_resolves() {
        let router = Router::new();
        router
            .add_route("*.example.com", make_backend("10.0.0.5:8080"))
            .unwrap();

        // Un subdominio cualquiera debe resolver al wildcard.
        assert!(router.resolve("foo.example.com").is_some());
        assert!(router.resolve("bar.example.com").is_some());

        // El padre exacto sin subdominio no debe resolver al wildcard.
        assert!(router.resolve("example.com").is_none());
    }

    #[test]
    fn router_exact_takes_priority_over_wildcard() {
        let router = Router::new();
        let wildcard_backend = make_backend("10.0.0.1:80");
        let exact_backend = make_backend("10.0.0.2:80");

        router
            .add_route("*.example.com", wildcard_backend)
            .unwrap();
        router
            .add_route("special.example.com", exact_backend.clone())
            .unwrap();

        let resolved = router.resolve("special.example.com").unwrap();
        assert_eq!(resolved.addr, exact_backend.addr);
    }

    #[test]
    fn router_rejects_empty_hostname() {
        let router = Router::new();
        assert!(router.add_route("", make_backend("10.0.0.1:80")).is_err());
    }

    #[test]
    fn router_rejects_hostname_with_injection_chars() {
        let router = Router::new();
        // Control characters.
        assert!(router
            .add_route("evil\x00host.com", make_backend("10.0.0.1:80"))
            .is_err());
        // Slash — no es carácter DNS válido.
        assert!(router
            .add_route("../etc/passwd", make_backend("10.0.0.1:80"))
            .is_err());
    }

    #[test]
    fn router_persist_and_reload(  ) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("routes.json");

        let router = Router::new();
        router
            .add_route("test.example.com", make_backend("10.1.1.1:8080"))
            .unwrap();
        router.persist_to_file(&path).unwrap();

        let router2 = Router::new();
        let loaded = router2.load_from_file(&path).unwrap();
        assert_eq!(loaded, 1);
        assert!(router2.resolve("test.example.com").is_some());
    }
}
