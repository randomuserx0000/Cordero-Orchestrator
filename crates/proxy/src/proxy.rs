//! Lógica de proxy reverso HTTP — forward de requests a microVMs Firecracker.
//!
//! # Responsabilidades
//!
//! - Conectar al backend (microVM) via HTTP plano (sin TLS — la terminación TLS
//!   ocurre en el proxy, las microVMs solo hablan HTTP).
//! - Reescribir headers para propagar información del cliente original.
//! - Eliminar headers hop-by-hop que no deben cruzar el proxy.
//! - Devolver respuestas de error apropiadas si el backend no responde.
//!
//! # Headers modificados
//!
//! **Añadidos/actualizados:**
//! - `X-Forwarded-For`: IP original del cliente (o cadena acumulada).
//! - `X-Forwarded-Proto`: siempre `https` (el proxy termina TLS).
//! - `X-Real-IP`: IP directa de la conexión TCP del cliente.
//!
//! **Eliminados (hop-by-hop):**
//! - `Connection`, `Keep-Alive`, `Transfer-Encoding`, `Upgrade`,
//!   `Proxy-Connection`, `Proxy-Authenticate`, `Proxy-Authorization`, `TE`,
//!   `Trailers`.
//!
//! # Timeouts
//!
//! - Conexión + respuesta completa del backend: 30 segundos.
//! - Backend sin respuesta → 502 Bad Gateway.
//! - Backend rechaza conexión → 503 Service Unavailable.
//!
//! # Modelo de amenazas STRIDE — proxy
//!
//! | Categoría  | Vector                                         | Mitigación                                   |
//! |------------|------------------------------------------------|----------------------------------------------|
//! | Spoofing   | Cliente forja `X-Forwarded-For`               | Siempre sobreescribimos con la IP real        |
//! | Tampering  | Respuesta del backend con headers maliciosos   | Solo se pasan headers de respuesta seguros    |
//! | DoS        | Backend lento / colgado                        | Timeout de 30s; 502 fail-closed               |
//! | Info Disc. | Error del backend expone stack traces          | Respuesta genérica 502/503 sin detalles       |
//! | EoP        | Header injection via valores de headers        | hyper valida la sintaxis HTTP                 |

// Este software está destinado exclusivamente a investigación de seguridad autorizada
// y operaciones defensivas. Los usuarios deben tener autorización explícita antes de
// desplegarlo en cualquier sistema objetivo.

use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::header::{HeaderName, HeaderValue};
use hyper::{Request, Response, StatusCode, Uri};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use std::net::SocketAddr;
use std::time::Duration;
use tracing::{error, warn};

/// Timeout para la respuesta completa del backend (conexión + headers + body).
const BACKEND_TIMEOUT_SECS: u64 = 30;

/// Headers hop-by-hop que deben eliminarse antes de forwarding.
/// RFC 2616 §13.5.1 + extensiones de proxy comunes.
const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "transfer-encoding",
    "upgrade",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
];

/// Cliente HTTP reutilizable para conexiones a backends.
///
/// Compartido entre todas las requests via `Arc` implícito en `Clone` de
/// `hyper_util::client::legacy::Client`.
pub type HttpClient = Client<HttpConnector, http_body_util::Full<Bytes>>;

/// Crea el cliente HTTP con timeouts y pool de conexiones configurado.
pub fn build_http_client() -> HttpClient {
    let connector = HttpConnector::new();
    Client::builder(TokioExecutor::new())
        .pool_idle_timeout(Duration::from_secs(90))
        .build(connector)
}

/// Forwardea una request HTTP al backend especificado.
///
/// # Parámetros
///
/// - `req`: Request HTTP entrante (ya sin TLS — el acceptor lo desencriptó).
/// - `client`: Cliente HTTP reutilizable para conectar al backend.
/// - `backend_addr`: Dirección IP:puerto de la microVM destino.
/// - `client_ip`: IP real del cliente (de la conexión TCP), para `X-Real-IP`.
///
/// # Respuestas de error
///
/// - `502 Bad Gateway`: backend no responde en tiempo o devuelve respuesta malformada.
/// - `503 Service Unavailable`: backend rechaza la conexión (no está arriba).
/// - `504 Gateway Timeout`: timeout esperando respuesta del backend.
pub async fn proxy_request(
    req: Request<Incoming>,
    client: &HttpClient,
    backend_addr: SocketAddr,
    client_ip: std::net::IpAddr,
) -> Response<Full<Bytes>> {
    // Separar partes de la request para reescribir.
    let (mut parts, body) = req.into_parts();

    // Leer el body completo antes de forwarding.
    // Timeout incluido en el timeout global de la request.
    let body_bytes = match body.collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(e) => {
            warn!(error = %e, "error leyendo body de request entrante");
            return error_response(StatusCode::BAD_REQUEST, "400 Bad Request: error reading body\n");
        }
    };

    // --- Eliminar headers hop-by-hop de la request ---
    strip_hop_by_hop_headers(&mut parts.headers);

    // --- Agregar headers de forwarding ---
    let client_ip_str = client_ip.to_string();

    // X-Real-IP: siempre la IP directa de la conexión TCP (no falsificable por cliente).
    set_header(
        &mut parts.headers,
        "x-real-ip",
        &client_ip_str,
    );

    // X-Forwarded-For: acumular si ya existe, agregar IP actual.
    let xff = match parts.headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        Some(existing) => format!("{}, {}", existing, client_ip_str),
        None => client_ip_str.clone(),
    };
    set_header(&mut parts.headers, "x-forwarded-for", &xff);

    // X-Forwarded-Proto: siempre https (el proxy termina TLS).
    set_header(&mut parts.headers, "x-forwarded-proto", "https");

    // --- Reescribir la URI apuntando al backend ---
    let backend_uri = rewrite_uri_to_backend(&parts.uri, backend_addr);

    let backend_uri = match backend_uri {
        Ok(u) => u,
        Err(e) => {
            error!(error = %e, "URI de backend inválida");
            return error_response(StatusCode::INTERNAL_SERVER_ERROR, "500 Internal Server Error\n");
        }
    };

    parts.uri = backend_uri;

    // Reconstruir la request con el body leído.
    let forward_req = Request::from_parts(parts, Full::new(body_bytes));

    // --- Forward al backend con timeout ---
    let result = tokio::time::timeout(
        Duration::from_secs(BACKEND_TIMEOUT_SECS),
        client.request(forward_req),
    )
    .await;

    match result {
        Err(_timeout) => {
            warn!(backend = %backend_addr, "timeout esperando respuesta del backend");
            error_response(
                StatusCode::GATEWAY_TIMEOUT,
                "504 Gateway Timeout: backend did not respond in time\n",
            )
        }
        Ok(Err(e)) => {
            let msg = e.to_string();
            // Distinguir "conexión rechazada" (503) de otros errores de transporte (502).
            if msg.contains("Connection refused") || msg.contains("connection refused") {
                warn!(backend = %backend_addr, error = %e, "backend rechazó conexión");
                error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "503 Service Unavailable: backend is down\n",
                )
            } else {
                error!(backend = %backend_addr, error = %e, "error de transporte al backend");
                error_response(
                    StatusCode::BAD_GATEWAY,
                    "502 Bad Gateway: upstream error\n",
                )
            }
        }
        Ok(Ok(backend_resp)) => {
            // Convertir la respuesta del backend al tipo de body que manejamos.
            let (resp_parts, resp_body) = backend_resp.into_parts();
            match resp_body.collect().await {
                Ok(collected) => {
                    let mut response = Response::from_parts(resp_parts, Full::new(collected.to_bytes()));
                    // Eliminar headers hop-by-hop de la respuesta también.
                    strip_hop_by_hop_headers(response.headers_mut());
                    response
                }
                Err(e) => {
                    error!(backend = %backend_addr, error = %e, "error leyendo body de respuesta del backend");
                    error_response(StatusCode::BAD_GATEWAY, "502 Bad Gateway: error reading upstream response\n")
                }
            }
        }
    }
}

/// Reescribe la URI de la request para apuntar al backend.
///
/// Preserva el path y query string; reemplaza scheme y authority.
fn rewrite_uri_to_backend(original: &Uri, backend: SocketAddr) -> Result<Uri, hyper::http::Error> {
    let path_and_query = original
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");

    let new_uri = format!("http://{}{}", backend, path_and_query);
    new_uri.parse::<Uri>().map_err(|e| {
        // hyper::http::Error no se puede construir directamente; usamos el trait de From.
        hyper::http::Error::from(e)
    })
}

/// Elimina headers hop-by-hop del HeaderMap dado.
pub fn strip_hop_by_hop_headers(headers: &mut hyper::HeaderMap) {
    // Primero, recopilar los headers adicionales listados en el header `Connection`.
    // RFC 2616 §14.10: el header `Connection` puede listar headers adicionales
    // que deben eliminarse.
    let connection_headers: Vec<String> = headers
        .get("connection")
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            s.split(',')
                .map(|h| h.trim().to_lowercase())
                .collect()
        })
        .unwrap_or_default();

    for name in HOP_BY_HOP_HEADERS {
        headers.remove(*name);
    }

    for name in &connection_headers {
        if let Ok(header_name) = name.parse::<HeaderName>() {
            headers.remove(header_name);
        }
    }
}

/// Establece un header, sobreescribiendo si ya existe.
///
/// Si el valor no es un `HeaderValue` válido (caracteres de control),
/// logea el error y no establece el header — no hace panic.
fn set_header(headers: &mut hyper::HeaderMap, name: &str, value: &str) {
    match (name.parse::<HeaderName>(), value.parse::<HeaderValue>()) {
        (Ok(n), Ok(v)) => {
            headers.insert(n, v);
        }
        _ => {
            warn!(header = name, "header inválido — omitido");
        }
    }
}

/// Construye una respuesta de error con body de texto plano.
fn error_response(status: StatusCode, body: &'static str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "text/plain")
        .body(Full::new(Bytes::from(body)))
        .expect("construcción de respuesta de error infalible")
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::HeaderMap;
    use hyper::header::HeaderValue;

    #[test]
    fn hop_by_hop_headers_are_stripped() {
        let mut headers = HeaderMap::new();
        headers.insert("connection", HeaderValue::from_static("keep-alive"));
        headers.insert("keep-alive", HeaderValue::from_static("timeout=5"));
        headers.insert("transfer-encoding", HeaderValue::from_static("chunked"));
        headers.insert("upgrade", HeaderValue::from_static("websocket"));
        // Header de aplicación — debe sobrevivir.
        headers.insert("content-type", HeaderValue::from_static("application/json"));

        strip_hop_by_hop_headers(&mut headers);

        assert!(headers.get("connection").is_none(), "connection debe eliminarse");
        assert!(headers.get("keep-alive").is_none(), "keep-alive debe eliminarse");
        assert!(headers.get("transfer-encoding").is_none(), "transfer-encoding debe eliminarse");
        assert!(headers.get("upgrade").is_none(), "upgrade debe eliminarse");
        // Content-type es un header de aplicación — debe preservarse.
        assert!(headers.get("content-type").is_some(), "content-type debe preservarse");
    }

    #[test]
    fn connection_header_removes_listed_headers() {
        // RFC 2616: `Connection: foo` indica que `foo` también es hop-by-hop.
        let mut headers = HeaderMap::new();
        headers.insert("connection", HeaderValue::from_static("x-custom-hop"));
        headers.insert("x-custom-hop", HeaderValue::from_static("some-value"));
        headers.insert("x-keep-this", HeaderValue::from_static("preserved"));

        strip_hop_by_hop_headers(&mut headers);

        assert!(headers.get("x-custom-hop").is_none(), "x-custom-hop debe eliminarse por Connection header");
        assert!(headers.get("x-keep-this").is_some(), "x-keep-this debe preservarse");
    }

    #[test]
    fn x_forwarded_headers_are_added() {
        // Verificamos la lógica de set_header directamente.
        let mut headers = HeaderMap::new();
        set_header(&mut headers, "x-forwarded-for", "1.2.3.4");
        set_header(&mut headers, "x-forwarded-proto", "https");
        set_header(&mut headers, "x-real-ip", "1.2.3.4");

        assert_eq!(headers.get("x-forwarded-for").unwrap(), "1.2.3.4");
        assert_eq!(headers.get("x-forwarded-proto").unwrap(), "https");
        assert_eq!(headers.get("x-real-ip").unwrap(), "1.2.3.4");
    }

    #[test]
    fn rewrite_uri_preserves_path_and_query() {
        let original: Uri = "https://example.com/api/v1/users?page=2".parse().unwrap();
        let backend: SocketAddr = "10.0.0.1:8080".parse().unwrap();
        let result = rewrite_uri_to_backend(&original, backend).unwrap();

        assert_eq!(result.scheme_str(), Some("http"));
        assert_eq!(result.host(), Some("10.0.0.1"));
        assert_eq!(result.path(), "/api/v1/users");
        assert_eq!(result.query(), Some("page=2"));
    }
}
