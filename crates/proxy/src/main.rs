//! cordero-proxy — edge router con terminación TLS automática (ACME).
//!
//! # Descripción
//!
//! Proxy reverso que actúa como punto de entrada del tráfico externo hacia
//! microVMs Firecracker corriendo `cordero-static`. Equivalente a Traefik
//! en la arquitectura Coolify, pero para microVMs en lugar de contenedores.
//!
//! # Flujo de arranque
//!
//! 1. Cargar `Config` desde variables de entorno (fail-closed si inválida).
//! 2. Restaurar tabla de rutas desde `routes_file`.
//! 3. Lanzar listener HTTP :80 — ACME HTTP-01 challenge + redirect → HTTPS.
//! 4. Lanzar listener HTTPS :443 — proxy principal con TLS terminado.
//! 5. Lanzar socket de control Unix para el orchestrator.
//! 6. Esperar SIGTERM/SIGINT y hacer shutdown graceful.
//!
//! # Descubrimiento dinámico de rutas
//!
//! El orchestrator conecta al socket Unix `/run/cordero/proxy.sock` y envía
//! comandos JSON para registrar/eliminar rutas cuando despliega o destruye
//! microVMs. El proxy no necesita reiniciarse para enrutar nuevos dominios.
//!
//! # Modelo de amenazas STRIDE — main
//!
//! | Categoría  | Vector                                        | Mitigación                                    |
//! |------------|-----------------------------------------------|-----------------------------------------------|
//! | DoS        | Flood de conexiones TCP en :80/:443           | tokio multi-thread con backpressure           |
//! | Spoofing   | Header `Host` forjado para ruta incorrecta   | Lookup exacto en tabla de rutas               |
//! | Info Disc. | Respuesta de error con detalles internos      | Errores genéricos 502/503 sin stack traces    |
//! | EoP        | Socket de control accesible por otros procesos| Permisos Unix 0600 en proxy.sock              |
//! | Tampering  | Modificación de rutas en disco durante op.   | Escritura atómica (rename) en persist         |

// Este software está destinado exclusivamente a investigación de seguridad autorizada
// y operaciones defensivas. Los usuarios deben tener autorización explícita antes de
// desplegarlo en cualquier sistema objetivo.

mod acme;
mod config;
mod control;
mod proxy;
mod router;
mod tls;

use config::Config;
use control::{run_control_server, DEFAULT_CONTROL_SOCKET};
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use router::Router;
use std::net::{IpAddr, SocketAddr, TcpListener as StdTcpListener};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    // -------------------------------------------------------------------------
    // 0. Inicializar logging estructurado JSON.
    //    El nivel se controla con RUST_LOG (default: info).
    // -------------------------------------------------------------------------
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(EnvFilter::from_default_env())
        .with_current_span(false)
        .init();

    info!(version = env!("CARGO_PKG_VERSION"), "cordero-proxy arrancando");

    // -------------------------------------------------------------------------
    // 1. Cargar configuración — fail-closed si PROXY_ACME_EMAIL no está.
    // -------------------------------------------------------------------------
    let config = Arc::new(Config::from_env());

    info!(
        http_port  = config.http_port,
        https_port = config.https_port,
        acme_email = %config.acme_email,
        acme_staging = config.acme_staging,
        acme_dir   = %config.acme_dir.display(),
        routes_file = %config.routes_file.display(),
        "configuración cargada"
    );

    // -------------------------------------------------------------------------
    // 2. Restaurar tabla de rutas desde disco.
    // -------------------------------------------------------------------------
    let router = Router::new();
    match router.load_from_file(&config.routes_file) {
        Ok(n) => info!(count = n, "rutas restauradas desde disco"),
        Err(e) => warn!(error = %e, "error cargando rutas — arrancando con tabla vacía"),
    }
    let router = Arc::new(router);

    // -------------------------------------------------------------------------
    // 3. Configurar TLS.
    //    En staging o con dominios reales, se usaría build_acme_config.
    //    Para el arranque inicial (sin rutas conocidas aún), generamos un
    //    certificado self-signed y lo actualizamos cuando lleguen rutas.
    //    Esto permite que el listener HTTPS esté disponible inmediatamente.
    // -------------------------------------------------------------------------
    let initial_domains: Vec<String> = router
        .list_routes()
        .keys()
        .filter(|h| !h.starts_with('*'))
        .cloned()
        .collect();

    let tls_config = tls::build_tls_config_self_signed(&initial_domains);
    let tls_acceptor = TlsAcceptor::from(tls_config);

    // -------------------------------------------------------------------------
    // 4. Crear TcpListeners para HTTP y HTTPS.
    // -------------------------------------------------------------------------
    let http_addr = SocketAddr::from(([0, 0, 0, 0], config.http_port));
    let https_addr = SocketAddr::from(([0, 0, 0, 0], config.https_port));

    let http_listener = bind_tcp(http_addr).unwrap_or_else(|e| {
        panic!("[FATAL] no se pudo hacer bind en {}: {}", http_addr, e)
    });

    let https_listener = bind_tcp(https_addr).unwrap_or_else(|e| {
        panic!("[FATAL] no se pudo hacer bind en {}: {}", https_addr, e)
    });

    info!(addr = %http_addr, "listener HTTP listo");
    info!(addr = %https_addr, "listener HTTPS listo");

    // -------------------------------------------------------------------------
    // 5. Canal de shutdown graceful.
    // -------------------------------------------------------------------------
    let (shutdown_tx, _shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);

    // -------------------------------------------------------------------------
    // 6. Lanzar servidor de control Unix.
    // -------------------------------------------------------------------------
    let control_socket = PathBuf::from(DEFAULT_CONTROL_SOCKET);
    let router_for_control = (*router).clone();
    let routes_file_for_control = config.routes_file.clone();
    tokio::spawn(async move {
        run_control_server(&control_socket, router_for_control, routes_file_for_control).await;
    });

    // -------------------------------------------------------------------------
    // 7. Lanzar listener HTTP :80.
    //    Maneja ACME HTTP-01 challenges y redirige el resto a HTTPS.
    // -------------------------------------------------------------------------
    let mut shutdown_rx_http = shutdown_tx.subscribe();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx_http.recv() => {
                    info!("HTTP listener: shutdown recibido");
                    break;
                }
                result = http_listener.accept() => {
                    let (stream, peer_addr) = match result {
                        Ok(p) => p,
                        Err(e) => {
                            error!(error = %e, "HTTP: error en accept");
                            continue;
                        }
                    };

                    let peer_ip = peer_addr.ip();
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let service = service_fn(move |req: Request<Incoming>| {
                            let peer_ip = peer_ip;
                            async move {
                                Ok::<Response<Full<Bytes>>, std::convert::Infallible>(
                                    handle_http_request(req, peer_ip).await
                                )
                            }
                        });

                        if let Err(e) = http1::Builder::new()
                            .serve_connection(io, service)
                            .await
                        {
                            // Errores de protocolo — típicamente conexiones abortadas. No hacer panic.
                            if !is_benign_connection_error(&e.to_string()) {
                                warn!(error = %e, peer = %peer_addr, "HTTP: error de conexión");
                            }
                        }
                    });
                }
            }
        }
    });

    // -------------------------------------------------------------------------
    // 8. Lanzar listener HTTPS :443.
    //    Termina TLS y forwarda al backend apropiado.
    // -------------------------------------------------------------------------
    let router_for_https = Arc::clone(&router);
    let http_client = Arc::new(proxy::build_http_client());
    let mut shutdown_rx_https = shutdown_tx.subscribe();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx_https.recv() => {
                    info!("HTTPS listener: shutdown recibido");
                    break;
                }
                result = https_listener.accept() => {
                    let (stream, peer_addr) = match result {
                        Ok(p) => p,
                        Err(e) => {
                            error!(error = %e, "HTTPS: error en accept");
                            continue;
                        }
                    };

                    let acceptor = tls_acceptor.clone();
                    let router = Arc::clone(&router_for_https);
                    let client = Arc::clone(&http_client);
                    let peer_ip = peer_addr.ip();

                    tokio::spawn(async move {
                        // Handshake TLS.
                        let tls_stream = match acceptor.accept(stream).await {
                            Ok(s) => s,
                            Err(e) => {
                                // Errores de handshake TLS son esperables (scanners, bots).
                                warn!(error = %e, peer = %peer_addr, "HTTPS: TLS handshake falló");
                                return;
                            }
                        };

                        let io = TokioIo::new(tls_stream);
                        let service = service_fn(move |req: Request<Incoming>| {
                            let router = Arc::clone(&router);
                            let client = Arc::clone(&client);
                            let peer_ip = peer_ip;
                            async move {
                                Ok::<Response<Full<Bytes>>, std::convert::Infallible>(
                                    handle_https_request(req, &router, &client, peer_ip).await
                                )
                            }
                        });

                        if let Err(e) = http1::Builder::new()
                            .serve_connection(io, service)
                            .await
                        {
                            if !is_benign_connection_error(&e.to_string()) {
                                warn!(error = %e, peer = %peer_addr, "HTTPS: error de conexión");
                            }
                        }
                    });
                }
            }
        }
    });

    // -------------------------------------------------------------------------
    // 9. Esperar señal de shutdown.
    // -------------------------------------------------------------------------
    tokio::select! {
        _ = wait_for_sigterm() => {
            info!("SIGTERM recibido — iniciando shutdown graceful");
        }
        _ = tokio::signal::ctrl_c() => {
            info!("SIGINT recibido — iniciando shutdown graceful");
        }
    }

    // Notificar a todos los listeners.
    let _ = shutdown_tx.send(());
    info!("cordero-proxy terminado");
}

// ---------------------------------------------------------------------------
// Handlers de request
// ---------------------------------------------------------------------------

/// Handler para el listener HTTP :80.
///
/// - Path `/.well-known/acme-challenge/*` → detectado y loguado (el challenge
///   real se gestiona via TLS-ALPN-01 en el listener HTTPS, o debe configurarse
///   con rustls-acme en producción).
/// - Todo lo demás → redirect 301 → HTTPS.
async fn handle_http_request(req: Request<Incoming>, _peer_ip: IpAddr) -> Response<Full<Bytes>> {
    let path = req.uri().path().to_string();

    if acme::is_acme_challenge_path(&path) {
        // En producción con rustls-acme completo, el token se serviría aquí.
        // Por ahora, devolvemos 404 — rustls-acme usa TLS-ALPN-01 por defecto
        // cuando está disponible, o debe integrarse el handler de tokens HTTP-01.
        warn!(path = %path, "ACME HTTP-01 challenge recibido — responder con token de rustls-acme");
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Full::new(Bytes::from(
                "ACME challenge handler not configured\n",
            )))
            .expect("respuesta 404 infalible");
    }

    acme::build_https_redirect(&req)
}

/// Handler para el listener HTTPS :443.
///
/// Resuelve el hostname desde el header `Host` y forwardea al backend.
async fn handle_https_request(
    req: Request<Incoming>,
    router: &Router,
    client: &proxy::HttpClient,
    peer_ip: IpAddr,
) -> Response<Full<Bytes>> {
    // Extraer hostname del header Host (sin el puerto).
    let host = match req.headers().get(hyper::header::HOST) {
        None => {
            warn!("request HTTPS sin header Host");
            return Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(Full::new(Bytes::from("400 Bad Request: missing Host header\n")))
                .expect("infalible");
        }
        Some(h) => match h.to_str() {
            Err(_) => {
                return Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .body(Full::new(Bytes::from("400 Bad Request: invalid Host header\n")))
                    .expect("infalible");
            }
            Ok(s) => {
                // Eliminar el puerto si está presente (e.g., "example.com:443" → "example.com").
                s.split(':').next().unwrap_or(s).to_string()
            }
        },
    };

    // Resolver el backend en la tabla de rutas.
    let backend = match router.resolve(&host) {
        Some(b) => b,
        None => {
            warn!(hostname = %host, "hostname sin ruta registrada");
            return Response::builder()
                .status(StatusCode::NOT_FOUND)
                .header("content-type", "text/plain")
                .body(Full::new(Bytes::from(format!(
                    "404 Not Found: no route for '{}'\n",
                    host
                ))))
                .expect("infalible");
        }
    };

    info!(
        hostname = %host,
        backend  = %backend.addr,
        instance = %backend.instance_id,
        "forwarding request"
    );

    proxy::proxy_request(req, client, backend.addr, peer_ip).await
}

// ---------------------------------------------------------------------------
// Utilidades
// ---------------------------------------------------------------------------

/// Crea un TcpListener estándar con SO_REUSEADDR, luego lo convierte a tokio.
fn bind_tcp(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let std_listener = StdTcpListener::bind(addr)?;
    std_listener.set_nonblocking(true)?;
    TcpListener::from_std(std_listener)
}

/// Espera SIGTERM en Unix.
async fn wait_for_sigterm() {
    #[cfg(unix)]
    {
        let mut sigterm = tokio::signal::unix::signal(
            tokio::signal::unix::SignalKind::terminate(),
        )
        .expect("no se pudo registrar handler SIGTERM");
        sigterm.recv().await;
    }
    #[cfg(not(unix))]
    {
        // En no-Unix (Windows), solo esperar indefinidamente.
        std::future::pending::<()>().await;
    }
}

/// Determina si un error de conexión es benigno (cliente desconectó antes de
/// que se completara la respuesta — comportamiento normal de bots/scanners).
fn is_benign_connection_error(msg: &str) -> bool {
    msg.contains("connection reset")
        || msg.contains("broken pipe")
        || msg.contains("Connection reset")
        || msg.contains("Broken pipe")
        || msg.contains("early eof")
}
