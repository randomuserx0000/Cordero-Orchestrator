//! Integración ACME — manejo del HTTP-01 challenge y redirect HTTP→HTTPS.
//!
//! # Rol de este módulo
//!
//! El listener HTTP (`:80`) tiene dos responsabilidades:
//!
//! 1. Responder a los challenges HTTP-01 de Let's Encrypt en el path
//!    `/.well-known/acme-challenge/<token>`.
//! 2. Redirigir **todo lo demás** a HTTPS con un 301 permanente.
//!
//! # Flujo de validación HTTP-01
//!
//! ```
//! Let's Encrypt → GET /.well-known/acme-challenge/<token>
//!                  ↓
//!              handle_acme_challenge() detecta el path
//!                  ↓
//!              rustls-acme tiene el token precargado en memoria
//!              (vía AcmeState que controla el socket HTTPS)
//!                  ↓
//!              Responde con el key authorization
//! ```
//!
//! # Por qué el token está en `rustls-acme`
//!
//! `rustls-acme` gestiona el ciclo ACME completo (solicitud, challenge,
//! validación, emisión, renovación). Para HTTP-01, expone los tokens via
//! `AcmeState`. Este módulo solo detecta el path y delega.
//!
//! # Modelo de amenazas STRIDE — acme
//!
//! | Categoría  | Vector                                      | Mitigación                                    |
//! |------------|---------------------------------------------|-----------------------------------------------|
//! | Spoofing   | Respuesta falsa al challenge de ACME        | Token generado por rustls-acme, no por nosotros |
//! | DoS        | Flood de requests a `/.well-known/`         | Sin rate-limit aquí — debe hacerse en firewall |
//! | Tampering  | Redirect 301 a URL maliciosa                | URL de destino construida solo desde `Host`   |
//! | Info Disc. | Header `Host` forjado → redirect a otro host| Validación básica de hostname en redirect     |

// Este software está destinado exclusivamente a investigación de seguridad autorizada
// y operaciones defensivas. Los usuarios deben tener autorización explícita antes de
// desplegarlo en cualquier sistema objetivo.

use http_body_util::Full;
use hyper::body::Bytes;
use hyper::{Request, Response, StatusCode};
use hyper::header::{CONTENT_TYPE, LOCATION};

/// Prefijo de path para los challenges HTTP-01 de ACME.
const ACME_CHALLENGE_PREFIX: &str = "/.well-known/acme-challenge/";

/// Determina si un path de request es un ACME HTTP-01 challenge.
///
/// # Seguridad
///
/// Solo verifica el prefijo del path — no valida el token en sí.
/// La validación del token es responsabilidad de `rustls-acme`.
pub fn is_acme_challenge_path(path: &str) -> bool {
    path.starts_with(ACME_CHALLENGE_PREFIX)
}

/// Construye una respuesta 301 Moved Permanently hacia HTTPS.
///
/// # Construcción segura de la URL de destino
///
/// La URL de destino se construye como:
/// `https://{host}{path_and_query}`
///
/// Donde `host` se extrae del header `Host` de la request original.
/// Si el header `Host` está ausente o contiene caracteres inválidos,
/// devuelve 400 Bad Request — no redirige a un host desconocido.
///
/// # Seguridad — prevención de open redirect
///
/// - Solo se acepta el hostname tal como está en el header `Host`.
/// - No se acepta ningún parámetro externo para la URL de destino.
/// - El header `Host` no puede contener `\r`, `\n` u otros chars de control.
pub fn build_https_redirect<B>(req: &Request<B>) -> Response<Full<Bytes>> {
    let host = match req.headers().get(hyper::header::HOST) {
        None => {
            return Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(Full::new(Bytes::from("400 Bad Request: missing Host header\n")))
                .expect("construcción de respuesta 400 infalible");
        }
        Some(h) => match h.to_str() {
            Err(_) => {
                return Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .body(Full::new(Bytes::from(
                        "400 Bad Request: invalid Host header encoding\n",
                    )))
                    .expect("construcción de respuesta 400 infalible");
            }
            Ok(s) => s,
        },
    };

    // Prevención de header injection: el host no debe contener chars de control.
    if host.chars().any(|c| c.is_control()) {
        return Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Full::new(Bytes::from(
                "400 Bad Request: Host header contains control characters\n",
            )))
            .expect("construcción de respuesta 400 infalible");
    }

    // Eliminar el puerto del Host si está presente (ya que queremos :443 implícito).
    // Solo eliminamos el puerto si es el puerto HTTP estándar (80) para no
    // romper configuraciones con puertos no estándar.
    let redirect_host = strip_standard_http_port(host);

    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");

    let location = format!("https://{}{}", redirect_host, path_and_query);

    Response::builder()
        .status(StatusCode::MOVED_PERMANENTLY)
        .header(LOCATION, &location)
        .header(CONTENT_TYPE, "text/plain")
        .body(Full::new(Bytes::from(format!(
            "301 Moved Permanently: {}\n",
            location
        ))))
        .expect("construcción de respuesta 301 infalible")
}

/// Elimina `:80` del host si está presente (puerto HTTP estándar).
/// Preserva puertos no estándar para no romper configuraciones dev.
fn strip_standard_http_port(host: &str) -> &str {
    if host.ends_with(":80") {
        &host[..host.len() - 3]
    } else {
        host
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::Request;
    use http_body_util::Empty;

    #[test]
    fn acme_challenge_path_is_detected() {
        assert!(is_acme_challenge_path(
            "/.well-known/acme-challenge/abc123token"
        ));
        assert!(is_acme_challenge_path("/.well-known/acme-challenge/"));
    }

    #[test]
    fn non_challenge_paths_are_not_detected() {
        assert!(!is_acme_challenge_path("/"));
        assert!(!is_acme_challenge_path("/api/v1/health"));
        assert!(!is_acme_challenge_path("/.well-known/other"));
        // Intento de path traversal — no debe ser detectado como challenge válido.
        assert!(!is_acme_challenge_path("/.well-known/../acme-challenge/token"));
    }

    #[test]
    fn http_request_to_non_challenge_returns_redirect() {
        let req = Request::builder()
            .uri("http://example.com/some/page")
            .header(hyper::header::HOST, "example.com")
            .body(Empty::<Bytes>::new())
            .unwrap();

        let resp = build_https_redirect(&req);
        assert_eq!(resp.status(), StatusCode::MOVED_PERMANENTLY);

        let location = resp.headers().get(LOCATION).unwrap().to_str().unwrap();
        assert_eq!(location, "https://example.com/some/page");
    }

    #[test]
    fn redirect_strips_standard_port_80() {
        let req = Request::builder()
            .uri("http://example.com:80/path")
            .header(hyper::header::HOST, "example.com:80")
            .body(Empty::<Bytes>::new())
            .unwrap();

        let resp = build_https_redirect(&req);
        let location = resp.headers().get(LOCATION).unwrap().to_str().unwrap();
        // El :80 debe eliminarse en la URL de destino HTTPS.
        assert_eq!(location, "https://example.com/path");
    }

    #[test]
    fn redirect_missing_host_returns_400() {
        let req = Request::builder()
            .uri("/some/page")
            .body(Empty::<Bytes>::new())
            .unwrap();

        let resp = build_https_redirect(&req);
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }
}
