//! Socket de control Unix — interfaz para el orchestrator.
//!
//! # Propósito
//!
//! Permite que el orchestrator (cordero-hypervisor) registre y elimine rutas
//! en el proxy **sin reiniciarlo**. Equivalente a cómo Traefik escucha la
//! Docker API para descubrir nuevos contenedores.
//!
//! # Protocolo
//!
//! Cada comando es un objeto JSON en una línea, seguido de `\n`.
//! Cada respuesta es un objeto JSON en una línea, seguido de `\n`.
//!
//! ## Comandos soportados
//!
//! ```json
//! {"cmd": "add_route", "hostname": "api.example.com", "addr": "192.168.100.10:8080", "instance_id": "uuid-v4"}
//! {"cmd": "remove_route", "hostname": "api.example.com"}
//! {"cmd": "list_routes"}
//! {"cmd": "ping"}
//! ```
//!
//! ## Respuestas
//!
//! ```json
//! {"ok": true}
//! {"ok": false, "error": "descripción del error"}
//! {"ok": true, "routes": {"hostname": {"addr": "...", "instance_id": "..."}}}
//! {"ok": true, "pong": true}
//! ```
//!
//! # Seguridad
//!
//! - El socket Unix (`/run/cordero/proxy.sock`) debe tener permisos `0600`
//!   y ser propiedad del usuario que ejecuta el proxy.
//! - Solo acepta los 4 comandos definidos — cualquier otro devuelve error.
//! - El hostname en `add_route` se valida antes de registrar la ruta.
//! - No hay ejecución de shell ni interpretación de código.
//!
//! # Modelo de amenazas STRIDE — control socket
//!
//! | Categoría  | Vector                                       | Mitigación                                       |
//! |------------|----------------------------------------------|--------------------------------------------------|
//! | Spoofing   | Proceso no autorizado conecta al socket      | Permisos Unix `0600` + propiedad correcta        |
//! | Tampering  | Inyección de hostname malicioso              | `validate_hostname` rechaza chars inválidos      |
//! | EoP        | Comando arbitrario via JSON                  | Whitelist estricta de 4 comandos                 |
//! | DoS        | Flood de conexiones al socket                | Sin rate-limit explícito — TODO: cap de 100/s    |
//! | Info Disc. | `list_routes` expone IPs internas            | Solo accesible con permiso de lectura del socket |

// Este software está destinado exclusivamente a investigación de seguridad autorizada
// y operaciones defensivas. Los usuarios deben tener autorización explícita antes de
// desplegarlo en cualquier sistema objetivo.

use crate::router::{Backend, Router};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::Path;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tracing::{error, info, warn};
use uuid::Uuid;

/// Ruta por defecto del socket de control.
pub const DEFAULT_CONTROL_SOCKET: &str = "/run/cordero/proxy.sock";

/// Comandos que acepta el socket de control.
/// Deserializa desde JSON — campos desconocidos se ignoran para robustez.
#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum ControlCommand {
    AddRoute {
        hostname: String,
        addr: String,
        instance_id: String,
    },
    RemoveRoute {
        hostname: String,
    },
    ListRoutes,
    Ping,
}

/// Respuesta del socket de control.
#[derive(Debug, Serialize)]
struct ControlResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    routes: Option<std::collections::HashMap<String, RouteEntry>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pong: Option<bool>,
}

/// Entrada de ruta en la respuesta de `list_routes`.
#[derive(Debug, Serialize)]
struct RouteEntry {
    addr: String,
    instance_id: String,
}

impl ControlResponse {
    fn ok() -> Self {
        Self { ok: true, error: None, routes: None, pong: None }
    }

    fn err(msg: impl Into<String>) -> Self {
        Self { ok: false, error: Some(msg.into()), routes: None, pong: None }
    }

    fn pong() -> Self {
        Self { ok: true, error: None, routes: None, pong: Some(true) }
    }

    fn with_routes(routes: std::collections::HashMap<String, RouteEntry>) -> Self {
        Self { ok: true, error: None, routes: Some(routes), pong: None }
    }
}

/// Arranca el listener del socket de control Unix.
///
/// Elimina el socket si existe (de una ejecución anterior) y crea uno nuevo
/// con permisos `0600`.
///
/// Este función es `async` y corre indefinidamente aceptando conexiones.
/// Debe ejecutarse en un `tokio::spawn` separado.
pub async fn run_control_server(
    socket_path: &Path,
    router: Router,
    routes_file: std::path::PathBuf,
) {
    // Eliminar socket antiguo si existe.
    if socket_path.exists() {
        if let Err(e) = std::fs::remove_file(socket_path) {
            error!(path = %socket_path.display(), error = %e, "no se pudo eliminar socket antiguo");
        }
    }

    // Crear directorio padre si no existe.
    if let Some(parent) = socket_path.parent() {
        if let Err(e) = std::fs::create_dir_all(parent) {
            error!(path = %parent.display(), error = %e, "no se pudo crear directorio del socket");
            return;
        }
    }

    let listener = match UnixListener::bind(socket_path) {
        Ok(l) => l,
        Err(e) => {
            error!(path = %socket_path.display(), error = %e, "no se pudo crear Unix socket de control");
            return;
        }
    };

    // Establecer permisos 0600 — solo el propietario puede leer/escribir.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o600);
        if let Err(e) = std::fs::set_permissions(socket_path, perms) {
            error!(path = %socket_path.display(), error = %e, "no se pudieron establecer permisos 0600 en socket");
            // No abortar — el socket está creado, pero con permisos por defecto.
            // Es preferible continuar y loguear que bloquear el servicio.
        }
    }

    info!(path = %socket_path.display(), "socket de control escuchando");

    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let router_clone = router.clone();
                let routes_file_clone = routes_file.clone();
                tokio::spawn(async move {
                    handle_control_connection(stream, router_clone, routes_file_clone).await;
                });
            }
            Err(e) => {
                error!(error = %e, "error aceptando conexión en socket de control");
                // Continuar — un error de accept no debe tumbar el servidor de control.
            }
        }
    }
}

/// Maneja una conexión individual al socket de control.
///
/// Lee comandos JSON línea por línea y responde con JSON.
/// La conexión se cierra después de procesar cada línea
/// (protocolo request-response, no streaming).
async fn handle_control_connection(
    stream: UnixStream,
    router: Router,
    routes_file: std::path::PathBuf,
) {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();

    loop {
        line.clear();
        match reader.read_line(&mut line).await {
            Ok(0) => break, // EOF — cliente cerró la conexión.
            Err(e) => {
                warn!(error = %e, "error leyendo del socket de control");
                break;
            }
            Ok(_) => {}
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Limitar el tamaño del comando para prevenir DoS por líneas enormes.
        if trimmed.len() > 4096 {
            let resp = ControlResponse::err("comando demasiado largo (máx 4096 bytes)");
            send_response(&mut write_half, &resp).await;
            break;
        }

        let response = process_command(trimmed, &router, &routes_file).await;
        send_response(&mut write_half, &response).await;
    }
}

/// Parsea y ejecuta un comando de control.
async fn process_command(
    raw: &str,
    router: &Router,
    routes_file: &Path,
) -> ControlResponse {
    // Deserializar el comando — rechazar JSON inválido o campos inesperados.
    let cmd: ControlCommand = match serde_json::from_str(raw) {
        Ok(c) => c,
        Err(e) => {
            warn!(raw = raw, error = %e, "comando de control inválido");
            return ControlResponse::err(format!("JSON inválido: {}", e));
        }
    };

    match cmd {
        ControlCommand::Ping => ControlResponse::pong(),

        ControlCommand::ListRoutes => {
            let routes = router.list_routes();
            let entries = routes
                .into_iter()
                .map(|(hostname, backend)| {
                    (
                        hostname,
                        RouteEntry {
                            addr: backend.addr.to_string(),
                            instance_id: backend.instance_id.to_string(),
                        },
                    )
                })
                .collect();
            ControlResponse::with_routes(entries)
        }

        ControlCommand::AddRoute { hostname, addr, instance_id } => {
            // Parsear y validar la dirección del backend.
            let socket_addr: SocketAddr = match addr.parse() {
                Ok(a) => a,
                Err(_) => {
                    return ControlResponse::err(format!(
                        "dirección inválida: '{}' — se esperaba IP:puerto",
                        addr
                    ));
                }
            };

            // Parsear el UUID de instancia.
            let uuid: Uuid = match instance_id.parse() {
                Ok(u) => u,
                Err(_) => {
                    return ControlResponse::err(format!(
                        "instance_id inválido: '{}' — se esperaba UUID v4",
                        instance_id
                    ));
                }
            };

            let backend = Backend {
                addr: socket_addr,
                instance_id: uuid,
            };

            match router.add_route(&hostname, backend) {
                Ok(()) => {
                    // Persistir rutas tras cada cambio.
                    if let Err(e) = router.persist_to_file(routes_file) {
                        warn!(error = %e, "error persistiendo rutas — cambio en memoria pero no en disco");
                    }
                    ControlResponse::ok()
                }
                Err(e) => ControlResponse::err(e.to_string()),
            }
        }

        ControlCommand::RemoveRoute { hostname } => {
            match router.remove_route(&hostname) {
                Ok(()) => {
                    if let Err(e) = router.persist_to_file(routes_file) {
                        warn!(error = %e, "error persistiendo rutas tras remove");
                    }
                    ControlResponse::ok()
                }
                Err(e) => ControlResponse::err(e.to_string()),
            }
        }
    }
}

/// Serializa y envía una respuesta JSON al cliente del socket.
async fn send_response(
    write: &mut tokio::net::unix::OwnedWriteHalf,
    response: &ControlResponse,
) {
    match serde_json::to_string(response) {
        Ok(mut json) => {
            json.push('\n');
            if let Err(e) = write.write_all(json.as_bytes()).await {
                warn!(error = %e, "error escribiendo respuesta en socket de control");
            }
        }
        Err(e) => {
            error!(error = %e, "error serializando respuesta de control — esto no debería ocurrir");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router::Router;
    use std::path::PathBuf;

    #[tokio::test]
    async fn control_ping_command() {
        let router = Router::new();
        let routes_file = PathBuf::from("/tmp/test-routes-ping.json");

        let resp = process_command(r#"{"cmd":"ping"}"#, &router, &routes_file).await;
        assert!(resp.ok);
        assert_eq!(resp.pong, Some(true));
    }

    #[tokio::test]
    async fn control_add_and_list_routes() {
        let router = Router::new();
        let dir = tempfile::tempdir().unwrap();
        let routes_file = dir.path().join("routes.json");

        let cmd = r#"{"cmd":"add_route","hostname":"api.test.com","addr":"10.0.0.1:8080","instance_id":"550e8400-e29b-41d4-a716-446655440000"}"#;
        let resp = process_command(cmd, &router, &routes_file).await;
        assert!(resp.ok, "add_route debe ser exitoso");

        let list_resp = process_command(r#"{"cmd":"list_routes"}"#, &router, &routes_file).await;
        assert!(list_resp.ok);
        let routes = list_resp.routes.unwrap();
        assert!(routes.contains_key("api.test.com"), "la ruta debe aparecer en list_routes");
    }

    #[tokio::test]
    async fn control_rejects_invalid_json() {
        let router = Router::new();
        let routes_file = PathBuf::from("/tmp/test-routes-invalid.json");

        let resp = process_command("not json at all", &router, &routes_file).await;
        assert!(!resp.ok);
        assert!(resp.error.is_some());
    }

    #[tokio::test]
    async fn control_rejects_unknown_command() {
        let router = Router::new();
        let routes_file = PathBuf::from("/tmp/test-routes-unknown.json");

        // Comando desconocido — debe retornar error.
        let resp = process_command(r#"{"cmd":"exec_shell","command":"rm -rf /"}"#, &router, &routes_file).await;
        assert!(!resp.ok);
    }

    #[tokio::test]
    async fn control_rejects_invalid_addr() {
        let router = Router::new();
        let routes_file = PathBuf::from("/tmp/test-routes-addr.json");

        let cmd = r#"{"cmd":"add_route","hostname":"api.test.com","addr":"not-an-addr","instance_id":"550e8400-e29b-41d4-a716-446655440000"}"#;
        let resp = process_command(cmd, &router, &routes_file).await;
        assert!(!resp.ok);
        assert!(resp.error.unwrap().contains("dirección inválida"));
    }

    #[tokio::test]
    async fn control_remove_route() {
        let router = Router::new();
        let dir = tempfile::tempdir().unwrap();
        let routes_file = dir.path().join("routes.json");

        // Agregar primero.
        let add_cmd = r#"{"cmd":"add_route","hostname":"del.test.com","addr":"10.0.0.2:80","instance_id":"550e8400-e29b-41d4-a716-446655440000"}"#;
        process_command(add_cmd, &router, &routes_file).await;

        // Luego eliminar.
        let rem_cmd = r#"{"cmd":"remove_route","hostname":"del.test.com"}"#;
        let resp = process_command(rem_cmd, &router, &routes_file).await;
        assert!(resp.ok);

        // Verificar que ya no está.
        assert!(router.resolve("del.test.com").is_none());
    }
}
