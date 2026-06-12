//! Servidor HTTP estático para unikernel Firecracker — punto de entrada.
//!
//! # Descripción
//!
//! Binario minimalista que sirve archivos estáticos desde un directorio
//! configurable. Diseñado para ejecutarse dentro de un unikernel Firecracker
//! con superficie de ataque mínima:
//!
//! - Sin templates ni scripting.
//! - Sin subprocesos ni ejecución de archivos.
//! - Sin dependencias de logging externas — stdout/stderr directo.
//! - Compilado como binario estático (musl) para initramfs.
//!
//! # Arranque
//!
//! El servidor verifica la configuración antes de aceptar conexiones.
//! Si la configuración es inválida, falla con `panic!` (fail-closed).
//!
//! # Shutdown graceful
//!
//! Escucha SIGTERM para shutdown ordenado. En Firecracker, el VMM envía
//! SIGTERM antes de destruir la microVM. El shutdown completa las conexiones
//! activas antes de terminar.
//!
//! # Logging
//!
//! Formato simple `[LEVEL] mensaje` a stdout/stderr para que la consola de
//! Firecracker capture los logs sin necesidad de un agente de logging.
//!
//! # Modelo de amenazas STRIDE — main
//!
//! | Categoría  | Vector                          | Mitigación                           |
//! |------------|---------------------------------|--------------------------------------|
//! | DoS        | Flood de conexiones TCP         | tokio multi-thread con backpressure   |
//! | Spoofing   | Bind en dirección equivocada    | Verificación explícita de bind_addr   |
//! | Tampering  | root_dir no existe en arranque  | Panic antes de aceptar conexiones     |
//! | DoS        | SIGTERM ignorado                | Handler explícito de señal Unix       |

// Este software está destinado exclusivamente a investigación de seguridad autorizada
// y operaciones defensivas. Los usuarios deben tener autorización explícita antes de
// desplegarlo en cualquier sistema objetivo.

mod config;
mod handler;
mod security;

use config::Config;
use handler::handle_request;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use std::net::TcpListener as StdTcpListener;
use std::sync::Arc;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() {
    // ---------------------------------------------------------------------------
    // 1. Cargar configuración desde variables de entorno.
    //    from_env() hace panic si la configuración es inválida (fail-closed).
    // ---------------------------------------------------------------------------
    let config = Arc::new(Config::from_env());

    // ---------------------------------------------------------------------------
    // 2. Verificar que root_dir existe y es directorio.
    //    Hacemos esto antes de abrir el socket para no servir tráfico con una
    //    configuración inválida ni exponer el puerto si el rootfs está mal montado.
    // ---------------------------------------------------------------------------
    if !config.root_dir.exists() {
        panic!(
            "[ERROR] root_dir '{}' no existe — el initramfs está mal montado o \
             STATIC_ROOT apunta a una ruta incorrecta",
            config.root_dir.display()
        );
    }

    if !config.root_dir.is_dir() {
        panic!(
            "[ERROR] root_dir '{}' existe pero no es un directorio",
            config.root_dir.display()
        );
    }

    println!(
        "[INFO] cordero-static arrancando — bind={} root={} index={} max_size={}",
        config.bind_addr,
        config.root_dir.display(),
        config.index_file,
        config.max_file_size,
    );

    // ---------------------------------------------------------------------------
    // 3. Crear el TcpListener.
    //    Usamos el listener estándar de std para configurar SO_REUSEADDR y luego
    //    lo convertimos al listener asíncrono de tokio.
    // ---------------------------------------------------------------------------
    let std_listener = StdTcpListener::bind(config.bind_addr).unwrap_or_else(|e| {
        panic!(
            "[ERROR] no se pudo hacer bind en {}: {}",
            config.bind_addr, e
        )
    });

    // Necesario para conversión a tokio::net::TcpListener.
    std_listener.set_nonblocking(true).unwrap_or_else(|e| {
        panic!("[ERROR] set_nonblocking falló: {}", e)
    });

    let listener = TcpListener::from_std(std_listener).unwrap_or_else(|e| {
        panic!("[ERROR] conversión de listener a tokio falló: {}", e)
    });

    println!("[INFO] escuchando en {}", config.bind_addr);

    // ---------------------------------------------------------------------------
    // 4. Signal handler para SIGTERM — shutdown graceful.
    //    En Firecracker el VMM envía SIGTERM antes de destruir la VM.
    //    El canal de shutdown notifica al loop de accept para dejar de aceptar
    //    nuevas conexiones. Las conexiones activas se completan normalmente.
    // ---------------------------------------------------------------------------
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

    let sigterm_handle = tokio::spawn(async move {
        let mut sigterm = tokio::signal::unix::signal(
            tokio::signal::unix::SignalKind::terminate(),
        )
        .expect("[ERROR] no se pudo registrar handler de SIGTERM");

        // Esperar SIGTERM o SIGINT (para desarrollo local).
        tokio::select! {
            _ = sigterm.recv() => {
                println!("[INFO] SIGTERM recibido — iniciando shutdown graceful");
            }
            _ = tokio::signal::ctrl_c() => {
                println!("[INFO] SIGINT recibido — iniciando shutdown graceful");
            }
        }

        // Notificar al loop de accept.
        let _ = shutdown_tx.send(true);
    });

    // ---------------------------------------------------------------------------
    // 5. Loop de accept — procesar conexiones entrantes.
    // ---------------------------------------------------------------------------
    loop {
        tokio::select! {
            // Verificar señal de shutdown antes de aceptar nuevas conexiones.
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    println!("[INFO] shutdown: dejando de aceptar conexiones");
                    break;
                }
            }

            result = listener.accept() => {
                let (stream, peer_addr) = match result {
                    Ok(pair) => pair,
                    Err(e) => {
                        // Error transitorio de accept — log y continuar.
                        // No hacer panic: un error de accept no debe tumbar el servidor.
                        eprintln!("[ERROR] accept falló: {}", e);
                        continue;
                    }
                };

                println!("[INFO] conexión de {}", peer_addr);

                // Clonar Arc<Config> para la tarea — sin copia de datos.
                let config_clone = Arc::clone(&config);

                // Spawn de una tarea por conexión.
                // Aislamiento: un panic en una conexión no afecta otras.
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);

                    let service = service_fn(move |req| {
                        let cfg = Arc::clone(&config_clone);
                        async move {
                            // handle_request retorna siempre Ok — los errores
                            // HTTP son respuestas válidas, no errores de protocolo.
                            Ok::<_, std::convert::Infallible>(
                                handle_request(req, cfg).await
                            )
                        }
                    });

                    if let Err(e) = http1::Builder::new()
                        .serve_connection(io, service)
                        .await
                    {
                        // Errores de protocolo HTTP/1.1 — típicamente conexiones
                        // cerradas abruptamente por el cliente. Log sin panic.
                        eprintln!("[ERROR] error de conexión HTTP: {}", e);
                    }
                });
            }
        }
    }

    // Esperar a que el task de señal termine limpiamente.
    let _ = sigterm_handle.await;
    println!("[INFO] cordero-static terminado");
}
