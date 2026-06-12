//! Handler HTTP principal del servidor estático.
//!
//! Este módulo implementa la lógica de serving directamente sobre hyper
//! sin ningún framework de alto nivel. Cada decisión de diseño minimiza
//! la superficie de ataque y sigue el principio de mínimo privilegio.
//!
//! # Flujo de una request
//!
//! ```text
//! Request entrante
//!   │
//!   ├─► Verificar método (solo GET/HEAD) ─── 405 si otro método
//!   │
//!   ├─► Extraer path del URI
//!   │
//!   ├─► sanitize_path() ─────────────────── 400 si traversal detectado
//!   │
//!   ├─► Si es directorio → append index_file
//!   │
//!   ├─► tokio::fs::File::open() ──────────── 404 si no existe
//!   │
//!   ├─► Verificar tamaño vs max_file_size ── 413 si excede
//!   │
//!   ├─► Detectar MIME type
//!   │
//!   ├─► Construir respuesta:
//!   │     GET  → contenido del archivo como body
//!   │     HEAD → body vacío, mismos headers
//!   │
//!   └─► Agregar security_headers() a TODAS las respuestas
//! ```
//!
//! # Decisión de diseño (ADR-003): Handler genérico sobre el tipo de body
//!
//! `handle_request` acepta `Request<B>` donde `B: hyper::body::Body` en lugar
//! de `Request<Incoming>` concreto. Esto permite:
//!
//! 1. Tests unitarios sin instanciar una conexión TCP real — se puede pasar
//!    `Request<Empty<Bytes>>` directamente.
//! 2. Flexibilidad futura si se necesita componer con middleware que transforma
//!    el body type.
//! 3. El body de la request entrante no se consume en este servidor (solo GET/HEAD)
//!    por lo que el tipo concreto es irrelevante para la lógica de negocio.
//!
//! # Modelo de amenazas STRIDE — módulo handler
//!
//! | Categoría     | Vector                              | Mitigación                           |
//! |---------------|-------------------------------------|--------------------------------------|
//! | Tampering     | HTTP method smuggling               | Lista blanca de métodos explícita     |
//! | Info. Discl.  | Stack traces en 500                 | Mensaje genérico, log solo en servidor|
//! | Info. Discl.  | Directory listing                   | Solo sirve index_file, nunca lista    |
//! | DoS           | Archivo de 10GB en RAM              | max_file_size rechaza con 413         |
//! | DoS           | Muchas conexiones lentas             | Timeout manejado por tokio + hyper    |
//! | Elev. Priv.   | Ejecutar archivos                   | Solo lectura — nunca execve           |
//!
//! # Modos de fallo
//!
//! | Error                        | Código HTTP | Body cliente    | Log servidor         |
//! |------------------------------|-------------|-----------------|----------------------|
//! | Método no permitido          | 405         | vacío           | no                   |
//! | Path con traversal/null      | 400         | vacío           | no                   |
//! | Archivo no encontrado        | 404         | vacío           | no                   |
//! | Archivo demasiado grande     | 413         | vacío           | tamaño real          |
//! | Error de I/O al leer         | 500         | vacío           | error real           |
//! | Error al obtener metadata    | 500         | vacío           | error real           |

// Este software está destinado exclusivamente a investigación de seguridad autorizada
// y operaciones defensivas. Los usuarios deben tener autorización explícita antes de
// desplegarlo en cualquier sistema objetivo.

use crate::config::Config;
use crate::security::{sanitize_path, security_headers};
// `http` se re-exporta desde hyper::http — sin dependencia directa adicional.
use hyper::http::{Method, Request, Response, StatusCode};
use hyper::http::header as http_header;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Bytes;
use std::sync::Arc;
use tokio::io::AsyncReadExt;

/// Tipo de body unificado para respuestas del servidor.
///
/// Encapsula tanto responses con contenido (Full) como sin contenido (Empty)
/// en un tipo boxeado dinámico. El error type es `std::io::Error` para
/// consistencia con las operaciones de filesystem.
pub type BoxBody = http_body_util::combinators::BoxBody<Bytes, std::io::Error>;

// ---------------------------------------------------------------------------
// Constructores de respuestas
// ---------------------------------------------------------------------------

/// Crea una respuesta de error con el código dado, body vacío y security headers.
///
/// Nunca incluye información diagnóstica en el body — fail-closed informativo.
fn error_response(status: StatusCode) -> Response<BoxBody> {
    let mut builder = Response::builder().status(status);

    for (name, value) in security_headers() {
        builder = builder.header(name, value);
    }

    // RFC 9110: 405 debe incluir un header Allow listando los métodos permitidos.
    if status == StatusCode::METHOD_NOT_ALLOWED {
        builder = builder.header(http_header::ALLOW, "GET, HEAD");
    }

    builder
        .body(empty_body())
        .expect("construcción de respuesta de error no debe fallar")
}

/// Body vacío con el tipo correcto para `BoxBody`.
#[inline]
fn empty_body() -> BoxBody {
    Empty::<Bytes>::new()
        .map_err(|e| match e {})
        .boxed()
}

// ---------------------------------------------------------------------------
// Handler principal
// ---------------------------------------------------------------------------

/// Procesa una request HTTP y devuelve la respuesta apropiada.
///
/// Genérico sobre `B: hyper::body::Body` para testabilidad sin conexión TCP.
/// En producción se llama con `B = hyper::body::Incoming`.
/// En tests se llama con `B = http_body_util::Empty<Bytes>`.
///
/// El body de la request no se consume — este servidor solo maneja GET y HEAD.
pub async fn handle_request<B>(
    req: Request<B>,
    config: Arc<Config>,
) -> Response<BoxBody>
where
    B: hyper::body::Body,
{
    // Paso 1: verificar método HTTP.
    // Solo GET y HEAD son aceptables para un servidor de archivos estáticos.
    match *req.method() {
        Method::GET | Method::HEAD => {}
        _ => {
            return error_response(StatusCode::METHOD_NOT_ALLOWED);
        }
    }

    let is_head = *req.method() == Method::HEAD;

    // Paso 2: extraer el path del URI (ya parseado por hyper).
    let request_path = req.uri().path();

    // Paso 3: sanitizar el path — gate de seguridad obligatorio.
    // None = intento de traversal o input malicioso → 400 (no 404).
    let sanitized = match sanitize_path(&config.root_dir, request_path) {
        Some(p) => p,
        None => {
            return error_response(StatusCode::BAD_REQUEST);
        }
    };

    // Paso 4: resolver directorio → index_file.
    // NUNCA listar directorios — solo servir el índice o 404.
    let file_path = if sanitized.is_dir() {
        sanitized.join(&config.index_file)
    } else {
        sanitized
    };

    // Paso 5: abrir el archivo con I/O asíncrono.
    let file = match tokio::fs::File::open(&file_path).await {
        Ok(f) => f,
        Err(e) => {
            if e.kind() == std::io::ErrorKind::NotFound {
                return error_response(StatusCode::NOT_FOUND);
            } else {
                eprintln!(
                    "[ERROR] I/O al abrir archivo para request '{}': {}",
                    request_path, e
                );
                return error_response(StatusCode::INTERNAL_SERVER_ERROR);
            }
        }
    };

    // Paso 6: verificar tamaño antes de leer — previene agotamiento de RAM.
    let metadata = match file.metadata().await {
        Ok(m) => m,
        Err(e) => {
            eprintln!(
                "[ERROR] metadata para request '{}': {}",
                request_path, e
            );
            return error_response(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };

    let file_size = metadata.len();
    if file_size > config.max_file_size {
        println!(
            "[INFO] 413 archivo demasiado grande: {} bytes (max: {}), path de request: {}",
            file_size, config.max_file_size, request_path
        );
        return error_response(StatusCode::PAYLOAD_TOO_LARGE);
    }

    // Paso 7: detectar MIME type por extensión — sin I/O adicional.
    let mime = mime_guess::from_path(&file_path)
        .first_or_octet_stream()
        .to_string();

    // Paso 8: construir builder con headers de contenido y seguridad.
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(http_header::CONTENT_TYPE, &mime)
        .header(http_header::CONTENT_LENGTH, file_size);

    for (name, value) in security_headers() {
        builder = builder.header(name, value);
    }

    // Paso 9: body según método.
    if is_head {
        println!("[INFO] 200 HEAD {}", request_path);
        return builder
            .body(empty_body())
            .expect("construcción de respuesta HEAD no debe fallar");
    }

    // GET: leer archivo completo en buffer pre-allocado.
    // Seguro porque file_size <= max_file_size (verificado arriba).
    let mut buf = Vec::with_capacity(file_size as usize);
    let mut reader = tokio::io::BufReader::new(file);

    if let Err(e) = reader.read_to_end(&mut buf).await {
        eprintln!(
            "[ERROR] lectura de archivo para request '{}': {}",
            request_path, e
        );
        return error_response(StatusCode::INTERNAL_SERVER_ERROR);
    }

    println!("[INFO] 200 GET {}", request_path);

    builder
        .body(
            Full::new(Bytes::from(buf))
                .map_err(|e| match e {})
                .boxed(),
        )
        .expect("construcción de respuesta GET no debe fallar")
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use hyper::http::Request;
    use http_body_util::{BodyExt, Empty};
    use hyper::body::Bytes;
    use std::io::Write as IoWrite;
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::sync::Arc;

    /// Crea una configuración de prueba apuntando a un directorio raíz dado.
    fn test_config(root: PathBuf) -> Arc<Config> {
        Arc::new(Config {
            bind_addr: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            root_dir: root,
            index_file: "index.html".to_string(),
            max_file_size: 50 * 1024 * 1024,
        })
    }

    /// Crea un directorio temporal con archivos de prueba.
    fn setup_www_root() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("tmpdir");
        let root = dir.path().to_path_buf();

        let mut f = std::fs::File::create(root.join("index.html")).unwrap();
        f.write_all(b"<html><body>test</body></html>").unwrap();

        let mut f = std::fs::File::create(root.join("style.css")).unwrap();
        f.write_all(b"body { color: red; }").unwrap();

        (dir, root)
    }

    /// Construye una Request de prueba con body vacío (Empty).
    /// Usa el body type genérico para evitar instanciar hyper::body::Incoming.
    fn make_request(method: Method, path: &str) -> Request<Empty<Bytes>> {
        Request::builder()
            .method(method)
            .uri(path)
            .body(Empty::new())
            .expect("request de prueba válida")
    }

    /// Verifica que todos los headers de seguridad requeridos están presentes.
    fn assert_security_headers_present(headers: &hyper::http::HeaderMap) {
        assert!(
            headers.contains_key("x-content-type-options"),
            "falta X-Content-Type-Options"
        );
        assert!(
            headers.contains_key("x-frame-options"),
            "falta X-Frame-Options"
        );
        assert!(
            headers.contains_key("content-security-policy"),
            "falta Content-Security-Policy"
        );
        assert!(
            headers.contains_key("referrer-policy"),
            "falta Referrer-Policy"
        );
        assert!(
            headers.contains_key("server"),
            "falta Server header"
        );
    }

    // -----------------------------------------------------------------------
    // Método no permitido
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn method_not_allowed_for_post() {
        let (_dir, root) = setup_www_root();
        let cfg = test_config(root);
        let resp = handle_request(make_request(Method::POST, "/index.html"), cfg).await;
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    #[tokio::test]
    async fn method_not_allowed_for_delete() {
        let (_dir, root) = setup_www_root();
        let cfg = test_config(root);
        let resp = handle_request(make_request(Method::DELETE, "/index.html"), cfg).await;
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    #[tokio::test]
    async fn method_not_allowed_for_put() {
        let (_dir, root) = setup_www_root();
        let cfg = test_config(root);
        let resp = handle_request(make_request(Method::PUT, "/anything"), cfg).await;
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    #[tokio::test]
    async fn method_not_allowed_includes_allow_header() {
        let (_dir, root) = setup_www_root();
        let cfg = test_config(root);
        let resp = handle_request(make_request(Method::POST, "/index.html"), cfg).await;
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert!(
            resp.headers().contains_key(http_header::ALLOW),
            "405 debe incluir header Allow"
        );
    }

    // -----------------------------------------------------------------------
    // Headers de seguridad en todas las respuestas
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn response_includes_security_headers_on_200() {
        let (_dir, root) = setup_www_root();
        let cfg = test_config(root);
        let resp = handle_request(make_request(Method::GET, "/index.html"), cfg).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_security_headers_present(resp.headers());
    }

    #[tokio::test]
    async fn response_includes_security_headers_on_404() {
        let (_dir, root) = setup_www_root();
        let cfg = test_config(root);
        let resp = handle_request(make_request(Method::GET, "/no-existe.html"), cfg).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert_security_headers_present(resp.headers());
    }

    #[tokio::test]
    async fn response_includes_security_headers_on_405() {
        let (_dir, root) = setup_www_root();
        let cfg = test_config(root);
        let resp = handle_request(make_request(Method::POST, "/index.html"), cfg).await;
        assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_security_headers_present(resp.headers());
    }

    #[tokio::test]
    async fn response_includes_security_headers_on_400() {
        let (_dir, root) = setup_www_root();
        let cfg = test_config(root);
        let resp = handle_request(make_request(Method::GET, "/../etc/passwd"), cfg).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_security_headers_present(resp.headers());
    }

    // -----------------------------------------------------------------------
    // Serving correcto
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn serves_existing_file_with_200() {
        let (_dir, root) = setup_www_root();
        let cfg = test_config(root);
        let resp = handle_request(make_request(Method::GET, "/index.html"), cfg).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn serves_index_for_root_path() {
        let (_dir, root) = setup_www_root();
        let cfg = test_config(root);
        let resp = handle_request(make_request(Method::GET, "/"), cfg).await;
        // "/" → directorio → index.html existe → 200
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn head_request_returns_empty_body() {
        let (_dir, root) = setup_www_root();
        let cfg = test_config(root);
        let resp = handle_request(make_request(Method::HEAD, "/index.html"), cfg).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        assert!(body_bytes.is_empty(), "HEAD debe retornar body vacío");
    }

    #[tokio::test]
    async fn get_returns_correct_body_content() {
        let (_dir, root) = setup_www_root();
        let cfg = test_config(root);
        let resp = handle_request(make_request(Method::GET, "/index.html"), cfg).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body_bytes = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body_bytes[..], b"<html><body>test</body></html>");
    }

    #[tokio::test]
    async fn returns_404_for_missing_file() {
        let (_dir, root) = setup_www_root();
        let cfg = test_config(root);
        let resp = handle_request(make_request(Method::GET, "/no-existe.txt"), cfg).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn returns_413_for_file_exceeding_max_size() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();

        // Archivo de 100 bytes — límite configurado en 50 bytes.
        let mut f = std::fs::File::create(root.join("big.bin")).unwrap();
        f.write_all(&vec![0u8; 100]).unwrap();

        let cfg = Arc::new(Config {
            bind_addr: "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            root_dir: root,
            index_file: "index.html".to_string(),
            max_file_size: 50,
        });

        let resp = handle_request(make_request(Method::GET, "/big.bin"), cfg).await;
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn traversal_attempt_returns_400_not_404() {
        let (_dir, root) = setup_www_root();
        let cfg = test_config(root);
        let resp = handle_request(make_request(Method::GET, "/../etc/passwd"), cfg).await;
        // 400, no 404: no revelar si el path objetivo existe.
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn content_type_set_for_css() {
        let (_dir, root) = setup_www_root();
        let cfg = test_config(root);
        let resp = handle_request(make_request(Method::GET, "/style.css"), cfg).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let ct = resp
            .headers()
            .get(http_header::CONTENT_TYPE)
            .expect("Content-Type")
            .to_str()
            .unwrap();
        assert!(ct.contains("text/css"), "Content-Type incorrecto: {}", ct);
    }

    #[tokio::test]
    async fn content_length_matches_file_size() {
        let (_dir, root) = setup_www_root();
        let cfg = test_config(root);
        let resp = handle_request(make_request(Method::GET, "/index.html"), cfg).await;
        let cl = resp
            .headers()
            .get(http_header::CONTENT_LENGTH)
            .expect("Content-Length")
            .to_str()
            .unwrap()
            .parse::<usize>()
            .unwrap();
        // El archivo index.html tiene "<html><body>test</body></html>" = 30 bytes
        assert_eq!(cl, b"<html><body>test</body></html>".len());
    }
}
