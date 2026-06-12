//! Cliente HTTP/1.1 sobre Unix socket para la API REST de Firecracker.
//!
//! Este software está destinado exclusivamente a investigación de seguridad
//! autorizada y operaciones defensivas. Los usuarios deben tener autorización
//! explícita antes de desplegarlo en cualquier sistema objetivo.
//!
//! # Diseño de seguridad
//!
//! - Sin TCP: la conexión es exclusivamente sobre Unix socket local.
//! - Sin reqwest, sin hyper: HTTP/1.1 implementado manualmente con
//!   `tokio::net::UnixStream` + `tokio::io`. Esto elimina toda la
//!   superficie de supply chain de librerías HTTP de terceros.
//! - Timeout global de 5s en cada request para evitar bloqueos indefinidos.
//! - Los response bodies se limitan a 1 MiB antes de deserializar.
//! - Toda entrada de la API se trata como hostil: se usa `serde_json::from_slice`
//!   sin `unsafe` y con límite explícito.
//!
//! # Protocolo
//!
//! Firecracker implementa HTTP/1.1 sobre Unix socket. El protocolo es:
//! 1. `<METHOD> <path> HTTP/1.1\r\n`
//! 2. Headers: `Host: localhost\r\n`, `Content-Type: application/json\r\n`, etc.
//! 3. `\r\n` (fin de headers)
//! 4. Body (para PUT/PATCH)
//! 5. Leer response: status line + headers + body (Content-Length o chunked)
//!
//! Firecracker siempre responde con `Content-Length` — nunca con chunked encoding.
//!
//! # Errores
//!
//! | Variante                  | Código   | Recuperable | Causa                                    |
//! |---------------------------|----------|-------------|------------------------------------------|
//! | `SocketNotFound`          | FC-001   | Sí          | El proceso Firecracker aún no arrancó   |
//! | `ConnectionRefused`       | FC-002   | Sí          | Socket existe pero Firecracker no escucha|
//! | `ApiError`                | FC-003   | No          | Firecracker devolvió status HTTP >= 400  |
//! | `Timeout`                 | FC-004   | Sí          | El request tardó más de 5s              |
//! | `Io`                      | FC-005   | Situacional | Error de I/O en el socket Unix          |
//! | `Json`                    | FC-006   | No          | Respuesta malformada (bug o versión FC)  |
//! | `BodyTooLarge`            | FC-007   | No          | Response body > 1 MiB (anómalo)         |
//! | `Protocol`                | FC-008   | No          | Respuesta HTTP malformada de Firecracker |

use std::path::PathBuf;
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tracing::{debug, warn};

/// Límite de tamaño del body de respuesta: 1 MiB.
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// Timeout para operaciones individuales de la API Firecracker.
const FC_API_TIMEOUT: Duration = Duration::from_secs(5);

/// Tamaño del buffer de lectura de respuesta HTTP.
const READ_BUF_SIZE: usize = 8192;

/// Error específico del cliente HTTP Firecracker.
#[derive(Debug, thiserror::Error)]
pub enum FirecrackerApiError {
    #[error("socket de Firecracker no encontrado en {0}")]
    SocketNotFound(PathBuf),

    #[error("conexión rechazada por Firecracker en {0}")]
    ConnectionRefused(PathBuf),

    #[error("API Firecracker devolvió error HTTP {status}: {body}")]
    ApiError { status: u16, body: String },

    #[error("timeout esperando respuesta de la API Firecracker")]
    Timeout,

    #[error("error de I/O en socket Unix: {0}")]
    Io(#[from] std::io::Error),

    #[error("respuesta JSON malformada de Firecracker: {0}")]
    Json(#[from] serde_json::Error),

    #[error("body de respuesta demasiado grande (>{} bytes)", MAX_RESPONSE_BYTES)]
    BodyTooLarge,

    #[error("respuesta HTTP malformada de Firecracker: {0}")]
    Protocol(String),
}

impl FirecrackerApiError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::SocketNotFound(_)    => "FC-001",
            Self::ConnectionRefused(_) => "FC-002",
            Self::ApiError { .. }      => "FC-003",
            Self::Timeout              => "FC-004",
            Self::Io(_)                => "FC-005",
            Self::Json(_)              => "FC-006",
            Self::BodyTooLarge         => "FC-007",
            Self::Protocol(_)          => "FC-008",
        }
    }

    pub fn is_retriable(&self) -> bool {
        matches!(
            self,
            Self::SocketNotFound(_) | Self::ConnectionRefused(_) | Self::Timeout
        )
    }
}

/// Implementa `Into<HypervisorError>` para poder usar `?` en el trait.
impl From<FirecrackerApiError> for cordero_hypervisor::HypervisorError {
    fn from(e: FirecrackerApiError) -> Self {
        match e {
            FirecrackerApiError::SocketNotFound(_) | FirecrackerApiError::Timeout => {
                cordero_hypervisor::HypervisorError::Timeout
            }
            FirecrackerApiError::ApiError { status, body } => {
                cordero_hypervisor::HypervisorError::Backend(format!(
                    "Firecracker HTTP {}: {}",
                    status, body
                ))
            }
            FirecrackerApiError::Json(e) => cordero_hypervisor::HypervisorError::Json(e),
            FirecrackerApiError::Io(e)   => cordero_hypervisor::HypervisorError::Io(e),
            other => cordero_hypervisor::HypervisorError::Backend(other.to_string()),
        }
    }
}

// ─── Resultado de parsear una respuesta HTTP ──────────────────────────────────

struct HttpResponse {
    status: u16,
    body: Vec<u8>,
}

// ─── Cliente HTTP/1.1 manual ─────────────────────────────────────────────────

/// Cliente HTTP/1.1 que se conecta a la API REST de Firecracker via Unix socket.
///
/// Cada método (`put`, `patch`, `get`) abre una nueva conexión Unix socket,
/// envía exactamente un request HTTP/1.1 y lee la respuesta completa.
///
/// # Implementación de HTTP/1.1
///
/// Se implementa un subconjunto minimal de HTTP/1.1 compatible con Firecracker:
/// - Request: `PUT`, `PATCH`, `GET` con body JSON opcional.
/// - Response: status line + headers (Content-Length) + body.
/// - No se soporta chunked transfer encoding (Firecracker no lo usa).
/// - No se soporta keep-alive (se reconecta por request).
pub struct FcApiClient {
    socket_path: PathBuf,
}

impl FcApiClient {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }

    /// Conecta al socket Unix con timeout.
    async fn connect(&self) -> Result<UnixStream, FirecrackerApiError> {
        if !self.socket_path.exists() {
            return Err(FirecrackerApiError::SocketNotFound(self.socket_path.clone()));
        }

        let stream =
            tokio::time::timeout(FC_API_TIMEOUT, UnixStream::connect(&self.socket_path))
                .await
                .map_err(|_| FirecrackerApiError::Timeout)?
                .map_err(|e| {
                    if e.kind() == std::io::ErrorKind::ConnectionRefused {
                        FirecrackerApiError::ConnectionRefused(self.socket_path.clone())
                    } else {
                        FirecrackerApiError::Io(e)
                    }
                })?;

        Ok(stream)
    }

    /// Construye el request HTTP/1.1 como bytes.
    ///
    /// Formato:
    /// ```text
    /// METHOD /path HTTP/1.1\r\n
    /// Host: localhost\r\n
    /// Content-Type: application/json\r\n      (si hay body)
    /// Content-Length: <N>\r\n                 (si hay body)
    /// Accept: application/json\r\n
    /// Connection: close\r\n
    /// \r\n
    /// <body>
    /// ```
    fn build_request(method: &str, path: &str, body: Option<&[u8]>) -> Vec<u8> {
        let mut req = format!(
            "{} {} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nConnection: close\r\n",
            method, path
        );

        if let Some(b) = body {
            req.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                b.len()
            ));
        }

        req.push_str("\r\n");

        let mut bytes = req.into_bytes();
        if let Some(b) = body {
            bytes.extend_from_slice(b);
        }
        bytes
    }

    /// Lee la respuesta HTTP/1.1 completa desde el stream.
    ///
    /// # Algoritmo
    /// 1. Leer bytes hasta encontrar `\r\n\r\n` (fin de headers).
    /// 2. Parsear status line (primera línea).
    /// 3. Buscar `Content-Length` en los headers.
    /// 4. Leer exactamente `Content-Length` bytes de body.
    ///
    /// # Seguridad
    /// - Si `Content-Length` supera `MAX_RESPONSE_BYTES`, retorna `BodyTooLarge`.
    /// - Si no hay `Content-Length`, el body se considera vacío (válido para
    ///   respuestas PUT/PATCH de Firecracker que devuelven 204 No Content).
    async fn read_response(stream: &mut UnixStream) -> Result<HttpResponse, FirecrackerApiError> {
        // Leer todo el response con timeout
        let mut buf = Vec::with_capacity(READ_BUF_SIZE);
        let mut tmp = [0u8; READ_BUF_SIZE];

        // Leer hasta encontrar \r\n\r\n (fin de headers) o timeout
        let read_future = async {
            loop {
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    break; // EOF
                }
                buf.extend_from_slice(&tmp[..n]);

                // Comprobar si ya tenemos los headers completos
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }

                // Límite de seguridad para headers (evitar OOM si servidor malicioso)
                if buf.len() > 64 * 1024 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "headers HTTP demasiado grandes",
                    ));
                }
            }
            Ok::<_, std::io::Error>(())
        };

        tokio::time::timeout(FC_API_TIMEOUT, read_future)
            .await
            .map_err(|_| FirecrackerApiError::Timeout)?
            .map_err(FirecrackerApiError::Io)?;

        // Separar headers de body inicial
        let header_end = buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| {
                FirecrackerApiError::Protocol("no se encontró fin de headers HTTP".into())
            })?;

        let header_bytes = &buf[..header_end];
        let body_so_far = &buf[header_end + 4..];

        // Parsear status line
        let header_str = std::str::from_utf8(header_bytes).map_err(|_| {
            FirecrackerApiError::Protocol("headers HTTP no son UTF-8".into())
        })?;

        let mut lines = header_str.lines();
        let status_line = lines
            .next()
            .ok_or_else(|| FirecrackerApiError::Protocol("respuesta HTTP vacía".into()))?;

        // "HTTP/1.1 200 OK" — extraer código de estado
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| {
                FirecrackerApiError::Protocol(format!(
                    "status line malformada: '{}'",
                    status_line
                ))
            })?;

        // Buscar Content-Length en headers
        let content_length: Option<usize> = lines
            .find_map(|line| {
                let lower = line.to_ascii_lowercase();
                if lower.starts_with("content-length:") {
                    line.splitn(2, ':')
                        .nth(1)
                        .and_then(|v| v.trim().parse().ok())
                } else {
                    None
                }
            });

        // Leer body según Content-Length
        let body = match content_length {
            None | Some(0) => {
                // 204 No Content u otras respuestas sin body
                Vec::new()
            }
            Some(len) => {
                if len > MAX_RESPONSE_BYTES {
                    warn!(len, limit = MAX_RESPONSE_BYTES, "body Firecracker excede límite");
                    return Err(FirecrackerApiError::BodyTooLarge);
                }

                let mut body = Vec::with_capacity(len);
                body.extend_from_slice(body_so_far);

                // Leer el resto del body si no llegó completo con los headers
                if body.len() < len {
                    let remaining = len - body.len();
                    let mut rest = vec![0u8; remaining];
                    let read_body_future =
                        stream.read_exact(&mut rest);

                    tokio::time::timeout(FC_API_TIMEOUT, read_body_future)
                        .await
                        .map_err(|_| FirecrackerApiError::Timeout)?
                        .map_err(FirecrackerApiError::Io)?;

                    body.extend_from_slice(&rest);
                }

                body
            }
        };

        Ok(HttpResponse { status, body })
    }

    /// Envía un request HTTP y retorna la respuesta parseada.
    async fn send(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<HttpResponse, FirecrackerApiError> {
        let request_bytes = Self::build_request(method, path, body);

        debug!(
            method,
            path,
            body_len = body.map(|b| b.len()).unwrap_or(0),
            "enviando request HTTP a Firecracker"
        );

        let mut stream = self.connect().await?;

        // Escribir request con timeout
        tokio::time::timeout(FC_API_TIMEOUT, stream.write_all(&request_bytes))
            .await
            .map_err(|_| FirecrackerApiError::Timeout)?
            .map_err(FirecrackerApiError::Io)?;

        // Leer respuesta
        let resp = Self::read_response(&mut stream).await?;

        debug!(
            method,
            path,
            status = resp.status,
            body_len = resp.body.len(),
            "respuesta HTTP Firecracker recibida"
        );

        Ok(resp)
    }

    /// Envía `PUT <path>` con un body JSON serializado.
    pub async fn put<T: Serialize>(
        &self,
        path: &str,
        body: &T,
    ) -> Result<(), FirecrackerApiError> {
        let body_bytes = serde_json::to_vec(body).map_err(FirecrackerApiError::Json)?;
        let resp = self.send("PUT", path, Some(&body_bytes)).await?;

        if resp.status >= 400 {
            let body_str = String::from_utf8_lossy(&resp.body).into_owned();
            warn!(path, status = resp.status, body = %body_str, "Firecracker error en PUT");
            return Err(FirecrackerApiError::ApiError {
                status: resp.status,
                body: body_str,
            });
        }

        Ok(())
    }

    /// Envía `PATCH <path>` con un body JSON serializado.
    pub async fn patch<T: Serialize>(
        &self,
        path: &str,
        body: &T,
    ) -> Result<(), FirecrackerApiError> {
        let body_bytes = serde_json::to_vec(body).map_err(FirecrackerApiError::Json)?;
        let resp = self.send("PATCH", path, Some(&body_bytes)).await?;

        if resp.status >= 400 {
            let body_str = String::from_utf8_lossy(&resp.body).into_owned();
            warn!(path, status = resp.status, body = %body_str, "Firecracker error en PATCH");
            return Err(FirecrackerApiError::ApiError {
                status: resp.status,
                body: body_str,
            });
        }

        Ok(())
    }

    /// Envía `GET <path>` y retorna el body JSON parseado.
    pub async fn get(&self, path: &str) -> Result<Value, FirecrackerApiError> {
        let resp = self.send("GET", path, None).await?;

        if resp.status >= 400 {
            let body_str = String::from_utf8_lossy(&resp.body).into_owned();
            warn!(path, status = resp.status, body = %body_str, "Firecracker error en GET");
            return Err(FirecrackerApiError::ApiError {
                status: resp.status,
                body: body_str,
            });
        }

        if resp.body.is_empty() {
            return Ok(Value::Null);
        }

        let value: Value = serde_json::from_slice(&resp.body).map_err(FirecrackerApiError::Json)?;
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Verifica que los bodies JSON para la API Firecracker son correctos.
    /// No realiza llamadas reales a ningún socket.
    #[test]
    fn fc_api_request_format_boot_source() {
        #[derive(serde::Serialize)]
        struct BootSource<'a> {
            kernel_image_path: &'a str,
            boot_args: &'a str,
        }

        let body = BootSource {
            kernel_image_path: "/boot/vmlinux",
            boot_args: "console=ttyS0 reboot=k",
        };

        let serialized = serde_json::to_value(&body).unwrap();
        assert_eq!(serialized["kernel_image_path"], "/boot/vmlinux");
        assert_eq!(serialized["boot_args"], "console=ttyS0 reboot=k");

        let bytes = serde_json::to_vec(&body).unwrap();
        let reparsed: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(reparsed, serialized);
    }

    #[test]
    fn fc_api_request_format_machine_config() {
        let body = json!({
            "vcpu_count": 2u32,
            "mem_size_mib": 512u64,
            "smt": false,
        });

        let bytes = serde_json::to_vec(&body).unwrap();
        let reparsed: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(reparsed["vcpu_count"], 2);
        assert_eq!(reparsed["mem_size_mib"], 512);
        assert_eq!(reparsed["smt"], false);
    }

    #[test]
    fn fc_api_request_format_drive() {
        let body = json!({
            "drive_id": "rootfs",
            "path_on_host": "/var/lib/cordero/rootfs.ext4",
            "is_root_device": true,
            "is_read_only": true,
        });

        let bytes = serde_json::to_vec(&body).unwrap();
        let reparsed: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(reparsed["drive_id"], "rootfs");
        assert_eq!(reparsed["is_root_device"], true);
        assert_eq!(reparsed["is_read_only"], true);
    }

    #[test]
    fn fc_api_request_format_action_start() {
        let body = json!({ "action_type": "InstanceStart" });
        let bytes = serde_json::to_vec(&body).unwrap();
        let reparsed: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(reparsed["action_type"], "InstanceStart");
    }

    #[test]
    fn fc_api_request_format_pause_resume() {
        let pause_body = json!({ "state": "Paused" });
        let resume_body = json!({ "state": "Resumed" });

        let p: Value =
            serde_json::from_slice(&serde_json::to_vec(&pause_body).unwrap()).unwrap();
        let r: Value =
            serde_json::from_slice(&serde_json::to_vec(&resume_body).unwrap()).unwrap();

        assert_eq!(p["state"], "Paused");
        assert_eq!(r["state"], "Resumed");
        assert_ne!(p, r);
    }

    /// Verifica que `build_request` genera peticiones HTTP/1.1 bien formadas.
    #[test]
    fn build_request_put_format() {
        let body = b"{\"vcpu_count\":2}";
        let req_bytes = FcApiClient::build_request("PUT", "/machine-config", Some(body));
        let req_str = std::str::from_utf8(&req_bytes).unwrap();

        assert!(req_str.starts_with("PUT /machine-config HTTP/1.1\r\n"));
        assert!(req_str.contains("Host: localhost\r\n"));
        assert!(req_str.contains("Content-Type: application/json\r\n"));
        assert!(req_str.contains(&format!("Content-Length: {}\r\n", body.len())));
        assert!(req_str.contains("Connection: close\r\n"));
        assert!(req_str.contains("\r\n\r\n"));
        assert!(req_str.ends_with("{\"vcpu_count\":2}"));
    }

    #[test]
    fn build_request_get_format() {
        let req_bytes = FcApiClient::build_request("GET", "/", None);
        let req_str = std::str::from_utf8(&req_bytes).unwrap();

        assert!(req_str.starts_with("GET / HTTP/1.1\r\n"));
        assert!(!req_str.contains("Content-Type"));
        assert!(!req_str.contains("Content-Length"));
        assert!(req_str.ends_with("\r\n\r\n"));
    }

    #[test]
    fn api_error_codes_are_consistent() {
        let err = FirecrackerApiError::Timeout;
        assert_eq!(err.code(), "FC-004");
        assert!(err.is_retriable());

        let err2 = FirecrackerApiError::BodyTooLarge;
        assert_eq!(err2.code(), "FC-007");
        assert!(!err2.is_retriable());

        let err3 = FirecrackerApiError::SocketNotFound(PathBuf::from("/tmp/test.sock"));
        assert_eq!(err3.code(), "FC-001");
        assert!(err3.is_retriable());
    }

    /// Verifica que `read_response` parsea correctamente una respuesta HTTP simulada.
    #[tokio::test]
    async fn read_response_parses_204_no_content() {
        use tokio::net::UnixListener;

        let sock_path = format!("/tmp/cordero-test-{}.sock", uuid::Uuid::new_v4().simple());
        let listener = UnixListener::bind(&sock_path).unwrap();

        // Servidor mock que devuelve 204 No Content
        let sock_path_clone = sock_path.clone();
        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            // Leer el request (descartar)
            let mut buf = [0u8; 1024];
            conn.read(&mut buf).await.unwrap();
            // Enviar 204
            conn.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });

        tokio::time::sleep(std::time::Duration::from_millis(10)).await;

        let client = FcApiClient::new(&sock_path);
        let result = client.put("/machine-config", &json!({"vcpu_count": 1})).await;

        // Cleanup
        server.await.unwrap();
        let _ = std::fs::remove_file(&sock_path_clone);

        assert!(result.is_ok(), "PUT con 204 debe ser OK: {:?}", result);
    }

    /// Verifica que `read_response` parsea correctamente una respuesta con body JSON.
    #[tokio::test]
    async fn read_response_parses_json_body() {
        use tokio::net::UnixListener;

        let sock_path = format!("/tmp/cordero-test-{}.sock", uuid::Uuid::new_v4().simple());
        let listener = UnixListener::bind(&sock_path).unwrap();
        let body_json = br#"{"state":"Running"}"#;

        let sock_path_clone = sock_path.clone();
        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            conn.read(&mut buf).await.unwrap();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body_json.len(),
                std::str::from_utf8(body_json).unwrap()
            );
            conn.write_all(response.as_bytes()).await.unwrap();
        });

        tokio::time::sleep(std::time::Duration::from_millis(10)).await;

        let client = FcApiClient::new(&sock_path);
        let result = client.get("/").await;

        server.await.unwrap();
        let _ = std::fs::remove_file(&sock_path_clone);

        let value = result.expect("GET debe retornar JSON");
        assert_eq!(value["state"], "Running");
    }

    /// Verifica que un error HTTP 400 se convierte en ApiError.
    #[tokio::test]
    async fn read_response_error_400_becomes_api_error() {
        use tokio::net::UnixListener;

        let sock_path = format!("/tmp/cordero-test-{}.sock", uuid::Uuid::new_v4().simple());
        let listener = UnixListener::bind(&sock_path).unwrap();
        let err_body = br#"{"fault_message":"Invalid memory size"}"#;

        let sock_path_clone = sock_path.clone();
        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            conn.read(&mut buf).await.unwrap();
            let response = format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                err_body.len(),
                std::str::from_utf8(err_body).unwrap()
            );
            conn.write_all(response.as_bytes()).await.unwrap();
        });

        tokio::time::sleep(std::time::Duration::from_millis(10)).await;

        let client = FcApiClient::new(&sock_path);
        let result = client.put("/machine-config", &json!({"mem_size_mib": 0})).await;

        server.await.unwrap();
        let _ = std::fs::remove_file(&sock_path_clone);

        assert!(
            matches!(result, Err(FirecrackerApiError::ApiError { status: 400, .. })),
            "debe ser ApiError 400, fue: {:?}",
            result
        );
    }
}
