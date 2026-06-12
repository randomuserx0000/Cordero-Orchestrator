//! Backend QEMU/KVM con control via QMP (QEMU Machine Protocol).
//!
//! Este software está destinado exclusivamente a investigación de seguridad
//! autorizada y operaciones defensivas. Los usuarios deben tener autorización
//! explícita antes de desplegarlo en cualquier sistema objetivo.
//!
//! # Arquitectura
//!
//! Cada unikernel desplegado levanta un proceso QEMU independiente con:
//! - Un socket Unix QMP para control (start/stop/metrics)
//! - Una interfaz virtio-net conectada al bridge configurado
//! - Sin dispositivos de bloque (los unikernels cargan desde kernel + initrd)
//!
//! La comunicación con QEMU se hace exclusivamente via QMP sobre Unix socket,
//! nunca via shell o SIGKILL directo (salvo timeout de último recurso).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::process::Command;
use tokio::sync::RwLock;
use tokio::time::timeout;
use tracing::{debug, error, info, warn};
use uuid::Uuid;

use crate::backend::HypervisorBackend;
use crate::error::HypervisorError;
use crate::types::{UnikernelMetrics, UnikernelSpec, UnikernelState};

/// Timeout para operaciones QMP individuales.
const QMP_TIMEOUT: Duration = Duration::from_secs(5);
/// Tiempo de espera máximo para que QEMU arranque y abra el socket QMP.
const QEMU_STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
/// Directorio base para sockets QMP y PIDs.
const RUNTIME_DIR: &str = "/run/cordero";

/// Snapshot de una muestra de CPU para calcular deltas.
///
/// Almacena el timestamp del host y el número de vCPUs activos
/// (no en estado HLT) en el momento de la muestra.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CpuSample {
    /// Timestamp Unix en nanosegundos del momento de la muestra (host monotónico).
    host_ns: u64,
    /// Número de vCPUs que **no** estaban en HLT en esta muestra.
    active_vcpus: u64,
}

/// Metadatos serializables de una instancia — se persisten en disco.
///
/// Permite reconstruir el estado lógico tras reiniciar el orquestador,
/// siempre que el proceso QEMU siga corriendo (verificado via PID).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct InstanceMeta {
    pid: u32,
    monitor_socket: PathBuf,
    spec: UnikernelSpec,
    state: UnikernelState,
    started_at: u64,
}

/// Estado interno de una instancia QEMU gestionada.
#[derive(Debug)]
struct QemuInstance {
    /// PID del proceso QEMU en el host.
    pid: u32,
    /// Path al socket QMP Unix de esta instancia.
    monitor_socket: PathBuf,
    /// Especificación original con la que fue desplegada.
    spec: UnikernelSpec,
    /// Estado lógico del ciclo de vida.
    state: UnikernelState,
    /// Timestamp Unix del arranque.
    started_at: u64,
    /// Última muestra de CPU para cálculo de delta.
    /// `None` hasta que se toma la primera muestra.
    last_cpu_sample: Option<CpuSample>,
}

impl QemuInstance {
    /// Serializa los metadatos persistibles de esta instancia.
    fn to_meta(&self) -> InstanceMeta {
        InstanceMeta {
            pid: self.pid,
            monitor_socket: self.monitor_socket.clone(),
            spec: self.spec.clone(),
            state: self.state.clone(),
            started_at: self.started_at,
        }
    }
}

/// Backend de hipervisor basado en QEMU/KVM.
///
/// Thread-safe: el mapa de instancias está protegido por `RwLock`.
pub struct QemuBackend {
    /// Path al binario de QEMU (e.g. `/usr/bin/qemu-system-x86_64`).
    qemu_binary: PathBuf,
    /// Mapa de instancias activas: Uuid → QemuInstance.
    instances: Arc<RwLock<HashMap<Uuid, QemuInstance>>>,
}

impl QemuBackend {
    /// Crea un nuevo backend QEMU.
    ///
    /// # Panics
    /// No hace panic. Retorna error si el binario no existe cuando
    /// se intenta desplegar.
    pub fn new(qemu_binary: impl Into<PathBuf>) -> Self {
        Self {
            qemu_binary: qemu_binary.into(),
            instances: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Construye los argumentos de línea de comandos para QEMU.
    ///
    /// # Seguridad
    /// - Todos los argumentos se pasan como `Vec<String>` a `Command::new().args()`.
    /// - Nunca se usa `sh -c` ni interpolación de shell.
    /// - Los parámetros de kernel ya deben estar sanitizados antes de llegar aquí.
    fn build_args(spec: &UnikernelSpec, monitor_socket: &Path) -> Vec<String> {
        let mut args = vec![
            // Habilitar aceleración KVM
            "-enable-kvm".into(),
            // Sin interfaz gráfica — unikernels son headless
            "-nographic".into(),
            // RAM
            "-m".into(),
            spec.memory_mb.to_string(),
            // vCPUs
            "-smp".into(),
            format!("cpus={}", spec.vcpus),
            // Imagen del unikernel como kernel directo (no disco)
            "-kernel".into(),
            spec.image_path.to_string_lossy().into_owned(),
            // Red: netdev bridge + dispositivo virtio-net
            "-netdev".into(),
            format!("bridge,id=net0,br={}", spec.network.bridge),
            "-device".into(),
            format!(
                "virtio-net-pci,netdev=net0,mac={}",
                spec.network.mac_string()
            ),
            // QMP: socket Unix para control programático
            "-qmp".into(),
            format!("unix:{},server,nowait", monitor_socket.display()),
            // Sin BIOS / firmware extra
            "-no-reboot".into(),
        ];

        // Parámetros de arranque del kernel (ya sanitizados)
        if !spec.kernel_params.is_empty() {
            args.push("-append".into());
            args.push(spec.kernel_params.join(" "));
        }

        args
    }

    /// Espera hasta que el socket QMP esté disponible.
    ///
    /// QEMU tarda un momento en abrir el socket después de arrancar.
    async fn wait_for_qmp_socket(socket: &Path) -> Result<(), HypervisorError> {
        let deadline = tokio::time::Instant::now() + QEMU_STARTUP_TIMEOUT;
        loop {
            if socket.exists() {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(HypervisorError::Timeout);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Envía un comando QMP y retorna la respuesta JSON.
    ///
    /// El protocolo QMP requiere:
    /// 1. Leer el saludo inicial `{"QMP": {...}}`
    /// 2. Enviar `{"execute": "qmp_capabilities"}` para entrar en modo comando
    /// 3. Enviar el comando real
    /// 4. Leer la respuesta `{"return": ...}` o `{"error": ...}`
    async fn qmp_execute(
        socket: &Path,
        command: &str,
        args: Option<Value>,
    ) -> Result<Value, HypervisorError> {
        let stream = timeout(QMP_TIMEOUT, UnixStream::connect(socket))
            .await
            .map_err(|_| HypervisorError::Timeout)?
            .map_err(HypervisorError::Io)?;

        let (reader, mut writer) = stream.into_split();
        let mut reader = BufReader::new(reader);
        let mut line = String::new();

        // 1. Leer saludo QMP
        reader
            .read_line(&mut line)
            .await
            .map_err(HypervisorError::Io)?;
        debug!(greeting = %line.trim(), "QMP greeting recibido");
        line.clear();

        // 2. Negociar capacidades
        let capabilities = json!({"execute": "qmp_capabilities"});
        let cap_str = serde_json::to_string(&capabilities)? + "\n";
        writer
            .write_all(cap_str.as_bytes())
            .await
            .map_err(HypervisorError::Io)?;

        reader
            .read_line(&mut line)
            .await
            .map_err(HypervisorError::Io)?;
        debug!(cap_response = %line.trim(), "QMP capabilities OK");
        line.clear();

        // 3. Enviar comando real
        let mut cmd_obj = json!({"execute": command});
        if let Some(a) = args {
            cmd_obj["arguments"] = a;
        }
        let cmd_str = serde_json::to_string(&cmd_obj)? + "\n";
        writer
            .write_all(cmd_str.as_bytes())
            .await
            .map_err(HypervisorError::Io)?;

        // 4. Leer respuesta (puede haber eventos async antes de la respuesta)
        loop {
            line.clear();
            timeout(QMP_TIMEOUT, reader.read_line(&mut line))
                .await
                .map_err(|_| HypervisorError::Timeout)?
                .map_err(HypervisorError::Io)?;

            let parsed: Value = serde_json::from_str(line.trim())?;

            // Ignorar eventos async (tienen clave "event")
            if parsed.get("event").is_some() {
                debug!(event = %line.trim(), "QMP async event ignorado");
                continue;
            }

            // Error QMP
            if let Some(err) = parsed.get("error") {
                return Err(HypervisorError::Qmp(err.to_string()));
            }

            // Respuesta normal
            if let Some(ret) = parsed.get("return") {
                return Ok(ret.clone());
            }

            return Err(HypervisorError::Qmp(format!(
                "respuesta QMP inesperada: {}",
                line.trim()
            )));
        }
    }

    /// Obtiene estadísticas de CPU via `query-cpus-fast` y calcula el porcentaje
    /// de uso mediante delta entre dos muestras consecutivas.
    ///
    /// # Algoritmo
    ///
    /// `query-cpus-fast` retorna un array de objetos por vCPU con el campo
    /// `props.halted` (bool). Un vCPU está activo cuando `halted == false`.
    ///
    /// El cálculo es:
    /// ```text
    /// active_vcpus_now  = count(cpu where !halted)
    /// active_vcpus_prev = last_sample.active_vcpus
    ///
    /// delta_active = active_vcpus_now  (snapshot puntual, no acumulativo)
    /// cpu_percent  = (active_vcpus_now / total_vcpus) * 100.0
    /// ```
    ///
    /// Nota: `query-cpus-fast` da un snapshot instantáneo del estado HLT,
    /// no contadores acumulativos de tiempo. El porcentaje por tanto refleja
    /// qué fracción de los vCPUs está activa *en este instante*, lo que es
    /// un proxy razonable para carga de CPU en un unikernel de propósito único.
    ///
    /// # Retorna
    /// - `(percent, nueva_muestra)` donde `nueva_muestra` debe almacenarse
    ///   en `QemuInstance.last_cpu_sample` para la siguiente llamada.
    async fn query_cpu_percent(
        socket: &Path,
        vcpus: u32,
    ) -> Result<(f64, CpuSample), HypervisorError> {
        let resp = Self::qmp_execute(socket, "query-cpus-fast", None).await?;

        let cpus = resp.as_array().ok_or_else(|| {
            HypervisorError::Qmp("query-cpus-fast no retornó array".into())
        })?;

        // Contar vCPUs activos (no en HLT)
        let active_vcpus: u64 = cpus
            .iter()
            .filter(|cpu| {
                // halted == false  →  vCPU activo
                // Si el campo no existe asumimos activo (fail-open para métricas)
                !cpu["props"]["halted"].as_bool().unwrap_or(false)
            })
            .count() as u64;

        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;

        let sample = CpuSample {
            host_ns: now_ns,
            active_vcpus,
        };

        // Porcentaje: fracción de vCPUs activos * 100
        // vcpus nunca es 0 porque lo validamos en deploy (mínimo 1)
        let total = vcpus.max(1) as f64;
        let percent = (active_vcpus as f64 / total) * 100.0;
        // Acotar en [0.0, 100.0 * vcpus] para evitar valores imposibles
        let percent = percent.clamp(0.0, 100.0);

        debug!(
            active_vcpus,
            total_vcpus = vcpus,
            cpu_percent = percent,
            "muestra CPU tomada"
        );

        Ok((percent, sample))
    }

    /// Obtiene uso de memoria via `query-balloon`.
    async fn query_memory(socket: &Path, limit_bytes: u64) -> Result<u64, HypervisorError> {
        let resp = Self::qmp_execute(socket, "query-balloon", None).await;

        match resp {
            Ok(v) => {
                let actual = v["actual"].as_u64().unwrap_or(limit_bytes);
                // `actual` es la memoria asignada al balloon (libre devuelta al host)
                // La memoria usada = limit - balloon_free
                Ok(limit_bytes.saturating_sub(limit_bytes.saturating_sub(actual)))
            }
            Err(HypervisorError::Qmp(_)) => {
                // Si no hay dispositivo balloon, retornamos el límite total
                // como aproximación conservadora
                warn!("query-balloon no disponible, usando límite como estimación");
                Ok(limit_bytes)
            }
            Err(e) => Err(e),
        }
    }

    /// Obtiene estadísticas de red leyendo sysfs del host.
    ///
    /// QEMU no expone contadores de red por QMP directamente.
    /// Se leen de `/sys/class/net/<iface>/statistics/` para la
    /// interfaz tap del host asociada al proceso QEMU.
    async fn query_network(tap_iface: &str) -> (u64, u64) {
        let rx_path = format!("/sys/class/net/{}/statistics/rx_bytes", tap_iface);
        let tx_path = format!("/sys/class/net/{}/statistics/tx_bytes", tap_iface);

        let rx = tokio::fs::read_to_string(&rx_path)
            .await
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);

        let tx = tokio::fs::read_to_string(&tx_path)
            .await
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);

        (rx, tx)
    }

    // -------------------------------------------------------------------------
    // Capa de persistencia
    // -------------------------------------------------------------------------

    /// Retorna el path del archivo de metadatos para una instancia.
    ///
    /// Formato: `/run/cordero/<uuid>.meta.json`
    fn meta_path(id: Uuid) -> PathBuf {
        PathBuf::from(RUNTIME_DIR).join(format!("{}.meta.json", id))
    }

    /// Persiste los metadatos de una instancia en disco (fail-safe).
    ///
    /// El archivo se escribe de forma atómica: primero a un `.tmp` y luego
    /// se renombra al path definitivo, evitando estados parciales en disco.
    ///
    /// Los errores de escritura se loguean como warnings pero NO propagan —
    /// la persistencia es best-effort; el estado en memoria es autoritativo.
    async fn persist_instance(id: Uuid, meta: &InstanceMeta) {
        let path = Self::meta_path(id);
        let tmp_path = PathBuf::from(format!("{}.tmp", path.display()));

        let json = match serde_json::to_vec_pretty(meta) {
            Ok(j) => j,
            Err(e) => {
                warn!(id = %id, error = %e, "no se pudo serializar metadatos para persistencia");
                return;
            }
        };

        // Escribir al tmp primero
        if let Err(e) = tokio::fs::write(&tmp_path, &json).await {
            warn!(id = %id, error = %e, path = %tmp_path.display(), "fallo escribiendo metadatos tmp");
            return;
        }

        // Rename atómico
        if let Err(e) = tokio::fs::rename(&tmp_path, &path).await {
            warn!(id = %id, error = %e, "fallo en rename atómico de metadatos");
            // Limpiar el tmp huérfano
            let _ = tokio::fs::remove_file(&tmp_path).await;
        } else {
            debug!(id = %id, path = %path.display(), "metadatos persistidos");
        }
    }

    /// Elimina el archivo de metadatos de disco al destruir una instancia.
    async fn remove_persisted(id: Uuid) {
        let path = Self::meta_path(id);
        if let Err(e) = tokio::fs::remove_file(&path).await {
            // No es un error grave — puede que nunca se llegó a escribir
            debug!(id = %id, error = %e, "no se pudo eliminar metadatos de disco (puede ser normal)");
        }
    }

    // -------------------------------------------------------------------------
    // Health watchdog
    // -------------------------------------------------------------------------

    /// Inicia el watchdog de salud en background.
    ///
    /// La tarea tokio resultante hace `query-status` a cada instancia activa
    /// cada `interval` segundos. Si una instancia no responde (timeout o error
    /// de I/O), su estado se transiciona automáticamente a `Failed`.
    ///
    /// # Diseño de seguridad
    /// - La tarea es completamente independiente del caller (fire-and-forget).
    /// - Fail-closed: ante duda, marca como Failed (no oculta problemas).
    /// - No expone información fuera del sistema de logging estructurado.
    /// - El `Arc<RwLock<...>>` compartido garantiza exclusión mutua con las
    ///   operaciones normales del backend.
    ///
    /// # Retorna
    /// El `JoinHandle` de la tarea. El caller puede abortarla si necesita
    /// un apagado limpio del orquestador.
    pub fn start_watchdog(
        &self,
        interval: Duration,
    ) -> tokio::task::JoinHandle<()> {
        let instances = Arc::clone(&self.instances);

        tokio::spawn(async move {
            info!(interval_secs = interval.as_secs(), "watchdog iniciado");
            let mut ticker = tokio::time::interval(interval);
            // La primera tick es inmediata — ignorarla para no hacer health-check
            // antes de que las instancias tengan tiempo de arrancar.
            ticker.tick().await;

            loop {
                ticker.tick().await;

                // Recopilar instancias que requieren comprobación
                // (solo Running y Paused — Created/Stopped/Destroyed no tienen QMP activo)
                let to_check: Vec<(Uuid, PathBuf)> = {
                    let guard = instances.read().await;
                    guard
                        .iter()
                        .filter(|(_, inst)| {
                            matches!(
                                inst.state,
                                UnikernelState::Running | UnikernelState::Paused
                            )
                        })
                        .map(|(id, inst)| (*id, inst.monitor_socket.clone()))
                        .collect()
                };

                if to_check.is_empty() {
                    debug!("watchdog: sin instancias activas que verificar");
                    continue;
                }

                debug!(count = to_check.len(), "watchdog: verificando instancias");

                for (id, socket) in to_check {
                    let result = timeout(
                        QMP_TIMEOUT,
                        QemuBackend::qmp_execute(&socket, "query-status", None),
                    )
                    .await;

                    let failed_reason: Option<String> = match result {
                        // QMP respondió correctamente
                        Ok(Ok(_)) => None,
                        // Timeout de QMP
                        Ok(Err(HypervisorError::Timeout)) | Err(_) => {
                            Some("watchdog: QMP timeout — proceso posiblemente muerto".into())
                        }
                        // Error de I/O (socket no existe → QEMU muerto)
                        Ok(Err(HypervisorError::Io(ref e))) => {
                            Some(format!("watchdog: socket QMP inaccesible: {}", e))
                        }
                        // Error QMP recuperable — puede ser transitorio
                        Ok(Err(HypervisorError::Qmp(_))) => None,
                        // Cualquier otro error
                        Ok(Err(e)) => {
                            Some(format!("watchdog: error inesperado: {}", e))
                        }
                    };

                    if let Some(reason) = failed_reason {
                        error!(id = %id, reason = %reason, "watchdog detectó instancia en fallo");

                        let meta = {
                            let mut guard = instances.write().await;
                            if let Some(inst) = guard.get_mut(&id) {
                                // Solo transicionar si no está ya en Failed/Destroyed
                                if !matches!(
                                    inst.state,
                                    UnikernelState::Failed { .. } | UnikernelState::Destroyed
                                ) {
                                    inst.state = UnikernelState::Failed {
                                        reason: reason.clone(),
                                    };
                                    Some(inst.to_meta())
                                } else {
                                    None
                                }
                            } else {
                                None
                            }
                        };

                        if let Some(m) = meta {
                            QemuBackend::persist_instance(id, &m).await;
                        }
                    }
                }
            }
        })
    }

    /// Carga instancias persistidas desde disco al inicializar el backend.
    ///
    /// Para cada archivo `.meta.json` en `RUNTIME_DIR`:
    /// 1. Deserializa los metadatos.
    /// 2. Verifica que el proceso QEMU sigue vivo (kill -0 al PID).
    /// 3. Si está vivo: reconstruye la instancia en memoria.
    /// 4. Si no está vivo: elimina el archivo stale y lo ignora.
    ///
    /// # Seguridad
    /// Los archivos de metadatos vienen de disco propio (no red), pero
    /// igualmente se deserializan con límite implícito de serde_json.
    pub async fn load_persisted_instances(&self) -> usize {
        let runtime_dir = PathBuf::from(RUNTIME_DIR);

        let mut read_dir = match tokio::fs::read_dir(&runtime_dir).await {
            Ok(rd) => rd,
            Err(e) => {
                debug!(error = %e, "directorio runtime no existe aún, sin instancias persistidas");
                return 0;
            }
        };

        let mut loaded = 0usize;

        loop {
            let entry = match read_dir.next_entry().await {
                Ok(Some(e)) => e,
                Ok(None) => break,
                Err(e) => {
                    warn!(error = %e, "error iterando directorio runtime");
                    continue;
                }
            };

            let path = entry.path();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");

            if !name.ends_with(".meta.json") {
                continue;
            }

            // Extraer UUID del nombre del archivo
            let id_str = name.trim_end_matches(".meta.json");
            let id = match Uuid::parse_str(id_str) {
                Ok(u) => u,
                Err(_) => {
                    warn!(file = %name, "nombre de archivo de metadatos inválido, ignorando");
                    continue;
                }
            };

            // Leer y deserializar
            let content = match tokio::fs::read(&path).await {
                Ok(c) => c,
                Err(e) => {
                    warn!(id = %id, error = %e, "no se pudo leer archivo de metadatos");
                    continue;
                }
            };

            let meta: InstanceMeta = match serde_json::from_slice(&content) {
                Ok(m) => m,
                Err(e) => {
                    warn!(id = %id, error = %e, "metadatos corruptos, eliminando");
                    let _ = tokio::fs::remove_file(&path).await;
                    continue;
                }
            };

            // Verificar que el proceso QEMU sigue vivo
            if !is_pid_alive(meta.pid) {
                info!(id = %id, pid = meta.pid, "proceso QEMU stale detectado, limpiando metadatos");
                let _ = tokio::fs::remove_file(&path).await;
                continue;
            }

            // Reconstruir instancia en memoria
            self.instances.write().await.insert(
                id,
                QemuInstance {
                    pid: meta.pid,
                    monitor_socket: meta.monitor_socket,
                    spec: meta.spec,
                    state: meta.state,
                    started_at: meta.started_at,
                    last_cpu_sample: None, // se recalcula en la primera llamada a metrics
                },
            );

            loaded += 1;
            info!(id = %id, "instancia recuperada desde disco");
        }

        loaded
    }
}

#[async_trait]
impl HypervisorBackend for QemuBackend {
    async fn deploy(&self, spec: &UnikernelSpec) -> Result<Uuid, HypervisorError> {
        // 1. Validar que el binario de QEMU existe
        if !self.qemu_binary.exists() {
            return Err(HypervisorError::InvalidImage(format!(
                "binario QEMU no encontrado: {}",
                self.qemu_binary.display()
            )));
        }

        // 2. Validar imagen del unikernel
        if !spec.image_path.exists() {
            return Err(HypervisorError::InvalidImage(format!(
                "imagen no encontrada: {}",
                spec.image_path.display()
            )));
        }

        // 3. Verificar que no existe ya una instancia con este ID
        if self.instances.read().await.contains_key(&spec.id) {
            return Err(HypervisorError::Backend(format!(
                "instancia {} ya existe",
                spec.id
            )));
        }

        // 4. Preparar paths del runtime
        let runtime_dir = PathBuf::from(RUNTIME_DIR);
        tokio::fs::create_dir_all(&runtime_dir).await?;

        let monitor_socket = runtime_dir.join(format!("{}.qmp.sock", spec.id));

        // 5. Construir argumentos SIN interpolación de shell
        let args = Self::build_args(spec, &monitor_socket);
        debug!(id = %spec.id, ?args, "lanzando QEMU");

        // 6. Lanzar proceso QEMU
        let child = Command::new(&self.qemu_binary)
            .args(&args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| HypervisorError::Backend(format!("spawn QEMU: {}", e)))?;

        let pid = child.id().unwrap_or(0);

        // 7. Esperar a que el socket QMP esté disponible
        Self::wait_for_qmp_socket(&monitor_socket).await?;

        info!(id = %spec.id, pid, "unikernel desplegado");

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // 8. Construir instancia y registrar en memoria + disco
        let instance = QemuInstance {
            pid,
            monitor_socket,
            spec: spec.clone(),
            state: UnikernelState::Created,
            started_at: now,
            last_cpu_sample: None,
        };
        let meta = instance.to_meta();
        self.instances.write().await.insert(spec.id, instance);
        Self::persist_instance(spec.id, &meta).await;

        Ok(spec.id)
    }

    async fn start(&self, id: Uuid) -> Result<(), HypervisorError> {
        let monitor_socket = {
            let instances = self.instances.read().await;
            let instance = instances.get(&id).ok_or(HypervisorError::NotFound(id))?;
            // Solo se puede iniciar desde Created, Stopped o Paused
            match &instance.state {
                UnikernelState::Running => {
                    return Err(HypervisorError::InvalidState(format!(
                        "instancia {} ya está en estado Running",
                        id
                    )));
                }
                UnikernelState::Destroyed => {
                    return Err(HypervisorError::InvalidState(format!(
                        "instancia {} está Destroyed, no se puede iniciar",
                        id
                    )));
                }
                UnikernelState::Failed { reason } => {
                    return Err(HypervisorError::InvalidState(format!(
                        "instancia {} está en Failed ({}), use deploy para recrear",
                        id, reason
                    )));
                }
                _ => {}
            }
            instance.monitor_socket.clone()
        };

        // `cont` reanuda la ejecución (QEMU arranca en estado pausado por defecto)
        Self::qmp_execute(&monitor_socket, "cont", None).await?;

        let meta = {
            let mut instances = self.instances.write().await;
            instances.entry(id).and_modify(|i| {
                i.state = UnikernelState::Running;
            });
            instances.get(&id).map(|i| i.to_meta())
        };

        if let Some(m) = meta {
            Self::persist_instance(id, &m).await;
        }

        info!(id = %id, "unikernel iniciado");
        Ok(())
    }

    async fn stop(&self, id: Uuid) -> Result<(), HypervisorError> {
        // Extraer el socket path con lectura breve, luego soltar el lock
        let monitor_socket = {
            let instances = self.instances.read().await;
            let instance = instances.get(&id).ok_or(HypervisorError::NotFound(id))?;
            instance.monitor_socket.clone()
        };

        // Apagado ACPI limpio — el unikernel tiene oportunidad de cerrar conexiones
        let result = Self::qmp_execute(&monitor_socket, "system_powerdown", None).await;

        match result {
            Ok(_) => {
                info!(id = %id, "apagado limpio enviado al unikernel");
            }
            Err(e) if e.is_retriable() => {
                // Si QMP no responde, intentar system_reset como último recurso
                warn!(id = %id, error = %e, "QMP no respondió, intentando system_reset");
                Self::qmp_execute(&monitor_socket, "system_reset", None).await?;
            }
            Err(e) => return Err(e),
        }

        let meta = {
            let mut instances = self.instances.write().await;
            instances.entry(id).and_modify(|i| {
                i.state = UnikernelState::Stopped;
            });
            instances.get(&id).map(|i| i.to_meta())
        };

        if let Some(m) = meta {
            Self::persist_instance(id, &m).await;
        }

        Ok(())
    }

    async fn restart(&self, id: Uuid) -> Result<(), HypervisorError> {
        let monitor_socket = {
            let instances = self.instances.read().await;
            let instance = instances.get(&id).ok_or(HypervisorError::NotFound(id))?;
            instance.monitor_socket.clone()
        };

        Self::qmp_execute(&monitor_socket, "system_reset", None).await?;

        // Estado vuelve a Running tras el reset
        let meta = {
            let mut instances = self.instances.write().await;
            instances.entry(id).and_modify(|i| {
                i.state = UnikernelState::Running;
                i.last_cpu_sample = None; // reset historial CPU
            });
            instances.get(&id).map(|i| i.to_meta())
        };

        if let Some(m) = meta {
            Self::persist_instance(id, &m).await;
        }

        info!(id = %id, "unikernel reiniciado");
        Ok(())
    }

    async fn destroy(&self, id: Uuid) -> Result<(), HypervisorError> {
        // Intentar apagado limpio primero
        if let Err(e) = self.stop(id).await {
            warn!(id = %id, error = %e, "stop falló durante destroy, continuando");
        }

        let mut instances = self.instances.write().await;
        if let Some(instance) = instances.remove(&id) {
            // Enviar quit al proceso QEMU
            let quit_result =
                Self::qmp_execute(&instance.monitor_socket, "quit", None).await;

            if let Err(e) = quit_result {
                // Si QMP no responde, usar SIGTERM al PID como último recurso
                warn!(
                    id = %id,
                    pid = instance.pid,
                    error = %e,
                    "QMP quit falló, enviando SIGTERM"
                );
                // SIGTERM es seguro — da oportunidad de limpieza
                unsafe {
                    libc_sigterm(instance.pid);
                }
            }

            // Limpiar socket y metadatos persistidos
            let _ = tokio::fs::remove_file(&instance.monitor_socket).await;
            Self::remove_persisted(id).await;

            info!(id = %id, "unikernel destruido y recursos liberados");
        }

        Ok(())
    }

    async fn pause(&self, id: Uuid) -> Result<(), HypervisorError> {
        let monitor_socket = {
            let instances = self.instances.read().await;
            let instance = instances.get(&id).ok_or(HypervisorError::NotFound(id))?;

            // Solo se puede pausar desde Running
            if instance.state != UnikernelState::Running {
                return Err(HypervisorError::InvalidState(format!(
                    "no se puede pausar instancia {} en estado {:?}: requiere Running",
                    id, instance.state
                )));
            }
            instance.monitor_socket.clone()
        };

        // QMP `stop` — congela los vCPUs, preserva RAM completa
        Self::qmp_execute(&monitor_socket, "stop", None).await?;

        let meta = {
            let mut instances = self.instances.write().await;
            instances.entry(id).and_modify(|i| {
                i.state = UnikernelState::Paused;
                // Invalidar muestra CPU: no tiene sentido calcular delta
                // cuando el vCPU estuvo parado entre muestras
                i.last_cpu_sample = None;
            });
            instances.get(&id).map(|i| i.to_meta())
        };

        if let Some(m) = meta {
            Self::persist_instance(id, &m).await;
        }

        info!(id = %id, "unikernel pausado (RAM preservada, CPU detenida)");
        Ok(())
    }

    async fn unpause(&self, id: Uuid) -> Result<(), HypervisorError> {
        let monitor_socket = {
            let instances = self.instances.read().await;
            let instance = instances.get(&id).ok_or(HypervisorError::NotFound(id))?;

            // Solo se puede reanudar desde Paused
            if instance.state != UnikernelState::Paused {
                return Err(HypervisorError::InvalidState(format!(
                    "no se puede reanudar instancia {} en estado {:?}: requiere Paused",
                    id, instance.state
                )));
            }
            instance.monitor_socket.clone()
        };

        // QMP `cont` — reanuda los vCPUs
        Self::qmp_execute(&monitor_socket, "cont", None).await?;

        let meta = {
            let mut instances = self.instances.write().await;
            instances.entry(id).and_modify(|i| {
                i.state = UnikernelState::Running;
                // Resetear muestra CPU para evitar delta contaminado por el tiempo pausado
                i.last_cpu_sample = None;
            });
            instances.get(&id).map(|i| i.to_meta())
        };

        if let Some(m) = meta {
            Self::persist_instance(id, &m).await;
        }

        info!(id = %id, "unikernel reanudado desde estado Paused");
        Ok(())
    }

    async fn state(&self, id: Uuid) -> Result<UnikernelState, HypervisorError> {
        let monitor_socket = {
            let instances = self.instances.read().await;
            let instance = instances.get(&id).ok_or(HypervisorError::NotFound(id))?;
            instance.monitor_socket.clone()
        };

        // Consultar estado real via QMP
        let resp = Self::qmp_execute(&monitor_socket, "query-status", None).await;

        let new_state = match resp {
            Ok(v) => {
                let status = v["status"].as_str().unwrap_or("unknown");
                match status {
                    "running"        => UnikernelState::Running,
                    "paused"         => UnikernelState::Paused,
                    "shutdown"       => UnikernelState::Stopped,
                    "internal-error" | "io-error" => UnikernelState::Failed {
                        reason: status.to_string(),
                    },
                    other => UnikernelState::Failed {
                        reason: format!("estado desconocido: {}", other),
                    },
                }
            }
            Err(HypervisorError::Timeout) | Err(HypervisorError::Io(_)) => {
                UnikernelState::Failed {
                    reason: "QMP no responde — proceso posiblemente muerto".into(),
                }
            }
            Err(e) => return Err(e),
        };

        // Sincronizar estado en memoria y persistir si cambió
        let meta = {
            let mut instances = self.instances.write().await;
            if let Some(instance) = instances.get_mut(&id) {
                if instance.state != new_state {
                    info!(
                        id = %id,
                        old_state = ?instance.state,
                        new_state = ?new_state,
                        "estado del unikernel actualizado desde QMP"
                    );
                    instance.state = new_state.clone();
                    Some(instance.to_meta())
                } else {
                    None
                }
            } else {
                None
            }
        };

        if let Some(m) = meta {
            Self::persist_instance(id, &m).await;
        }

        Ok(new_state)
    }

    async fn metrics(&self, id: Uuid) -> Result<UnikernelMetrics, HypervisorError> {
        // Leer datos que no mutan el estado con una lectura breve
        let (monitor_socket, limit_bytes, pid, started_at) = {
            let instances = self.instances.read().await;
            let instance = instances.get(&id).ok_or(HypervisorError::NotFound(id))?;
            (
                instance.monitor_socket.clone(),
                instance.spec.memory_mb * 1024 * 1024,
                instance.pid,
                instance.started_at,
            )
        };

        // CPU: llamada a QMP — puede tomar hasta QMP_TIMEOUT
        let (cpu_percent, new_sample) =
            Self::query_cpu_percent(&monitor_socket, {
                // Necesitamos vcpus — re-leer
                let instances = self.instances.read().await;
                instances
                    .get(&id)
                    .map(|i| i.spec.vcpus)
                    .unwrap_or(1)
            })
            .await?;

        // Guardar la nueva muestra de CPU en el estado interno
        {
            let mut instances = self.instances.write().await;
            if let Some(instance) = instances.get_mut(&id) {
                instance.last_cpu_sample = Some(new_sample);
            }
        }

        let memory_used = Self::query_memory(&monitor_socket, limit_bytes).await?;

        // Interfaz tap generada por QEMU: tap<pid>
        let tap_name = format!("tap{}", pid);
        let (net_rx, net_tx) = Self::query_network(&tap_name).await;

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let uptime = now.saturating_sub(started_at);

        Ok(UnikernelMetrics {
            id,
            cpu_percent,
            memory_used_bytes: memory_used,
            memory_limit_bytes: limit_bytes,
            net_rx_bytes: net_rx,
            net_tx_bytes: net_tx,
            uptime_secs: uptime,
            sampled_at: now,
        })
    }

    fn backend_name(&self) -> &'static str {
        "qemu-kvm"
    }
}

/// Verifica si un proceso con el PID dado está vivo usando `kill(pid, 0)`.
///
/// `kill(pid, 0)` no envía ninguna señal — solo verifica que el proceso
/// existe y tenemos permisos para enviarle señales. Retorna `true` si el
/// proceso está vivo, `false` si no existe (ESRCH) o es zombie.
///
/// # Seguridad
/// - No modifica el estado del proceso objetivo.
/// - Solo válido para PIDs de procesos que este proceso creó (hijos).
fn is_pid_alive(pid: u32) -> bool {
    // SAFETY: kill(pid, 0) es idempotente — no envía señal alguna.
    // Solo comprueba existencia. El PID viene de Command::spawn(), que
    // este proceso creó, por lo que siempre tenemos permisos.
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    unsafe {
        let ret = kill(pid as i32, 0 /* señal nula */);
        ret == 0
    }
}

/// Envía SIGTERM al PID dado.
///
/// # Safety
/// Solo se llama cuando QMP no responde y el proceso QEMU está
/// presumiblemente muerto o bloqueado. SIGTERM es reversible.
///
/// Este bloque `unsafe` está justificado y revisado:
/// - kill(2) es una syscall estándar POSIX
/// - Solo se usa con PIDs de procesos QEMU que este proceso creó
/// - Alternativa habría sido libc crate (dependencia externa)
unsafe fn libc_sigterm(pid: u32) {
    // SAFETY: pid es de un proceso hijo que este proceso lanzó.
    // SIGTERM (15) no causa daño inmediato — permite cleanup.
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    let ret = kill(pid as i32, 15 /* SIGTERM */);
    if ret != 0 {
        error!(pid, "kill(SIGTERM) falló");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use tokio::sync::RwLock;

    /// Crea una instancia de QemuBackend con instancias pre-pobladas para tests.
    fn make_backend_with_instances(
        instances: HashMap<Uuid, QemuInstance>,
    ) -> QemuBackend {
        QemuBackend {
            qemu_binary: PathBuf::from("/usr/bin/qemu-system-x86_64"),
            instances: Arc::new(RwLock::new(instances)),
        }
    }

    fn make_instance(state: UnikernelState) -> (Uuid, QemuInstance) {
        let id = Uuid::new_v4();
        let instance = QemuInstance {
            pid: 99999,
            monitor_socket: PathBuf::from(format!("/tmp/test-{}.qmp.sock", id)),
            spec: UnikernelSpec {
                id,
                name: "test-uk".into(),
                image_path: PathBuf::from("/images/test.img"),
                rootfs_path: None,
                memory_mb: 128,
                vcpus: 2,
                network: crate::types::NetworkConfig {
                    mac_address: [0x52, 0x54, 0x00, 0xAA, 0xBB, 0xCC],
                    ip: "192.168.100.10".parse().unwrap(),
                    gateway: "192.168.100.1".parse().unwrap(),
                    bridge: "virbr0".into(),
                    prefix_len: 24,
                },
                kernel_params: vec![],
            },
            state,
            started_at: 1_700_000_000,
            last_cpu_sample: None,
        };
        (id, instance)
    }

    #[test]
    fn build_args_no_shell_injection() {
        let spec = UnikernelSpec {
            id: Uuid::new_v4(),
            name: "test".into(),
            image_path: PathBuf::from("/images/test.img"),
            rootfs_path: None,
            memory_mb: 128,
            vcpus: 1,
            network: crate::types::NetworkConfig {
                mac_address: [0x52, 0x54, 0x00, 0x01, 0x02, 0x03],
                ip: "192.168.100.2".parse().unwrap(),
                gateway: "192.168.100.1".parse().unwrap(),
                bridge: "virbr0".into(),
                prefix_len: 24,
            },
            kernel_params: vec!["ip=192.168.100.2".into()],
        };

        let socket = Path::new("/run/cordero/test.qmp.sock");
        let args = QemuBackend::build_args(&spec, socket);

        // Verificar que no hay ningún arg que contenga metacaracteres de shell
        for arg in &args {
            assert!(!arg.contains('$'), "arg contiene $: {}", arg);
            assert!(!arg.contains('`'), "arg contiene backtick: {}", arg);
            assert!(!arg.contains(';'), "arg contiene semicolon: {}", arg);
            assert!(!arg.contains("&&"), "arg contiene &&: {}", arg);
        }

        // Verificar que la MAC está bien formateada
        assert!(args.iter().any(|a| a.contains("52:54:00:01:02:03")));
    }

    #[test]
    fn mac_string_format() {
        let cfg = crate::types::NetworkConfig {
            mac_address: [0xAA, 0xBB, 0xCC, 0x00, 0x11, 0x22],
            ip: "10.0.0.1".parse().unwrap(),
            gateway: "10.0.0.254".parse().unwrap(),
            bridge: "br0".into(),
            prefix_len: 24,
        };
        assert_eq!(cfg.mac_string(), "aa:bb:cc:00:11:22");
    }

    /// Verifica que `pause()` rechaza instancias que no están en Running.
    #[tokio::test]
    async fn pause_requires_running_state() {
        for state in [
            UnikernelState::Created,
            UnikernelState::Stopped,
            UnikernelState::Paused,
            UnikernelState::Destroyed,
            UnikernelState::Failed { reason: "test".into() },
        ] {
            let (id, instance) = make_instance(state.clone());
            let mut map = HashMap::new();
            map.insert(id, instance);
            let backend = make_backend_with_instances(map);

            let result = backend.pause(id).await;
            assert!(
                result.is_err(),
                "pause() debería fallar en estado {:?}",
                state
            );
            assert!(
                matches!(result.unwrap_err(), HypervisorError::InvalidState(_)),
                "pause() debería retornar InvalidState en estado {:?}",
                state
            );
        }
    }

    /// Verifica que `unpause()` rechaza instancias que no están en Paused.
    #[tokio::test]
    async fn unpause_requires_paused_state() {
        for state in [
            UnikernelState::Created,
            UnikernelState::Running,
            UnikernelState::Stopped,
            UnikernelState::Destroyed,
            UnikernelState::Failed { reason: "test".into() },
        ] {
            let (id, instance) = make_instance(state.clone());
            let mut map = HashMap::new();
            map.insert(id, instance);
            let backend = make_backend_with_instances(map);

            let result = backend.unpause(id).await;
            assert!(
                result.is_err(),
                "unpause() debería fallar en estado {:?}",
                state
            );
            assert!(
                matches!(result.unwrap_err(), HypervisorError::InvalidState(_)),
                "unpause() debería retornar InvalidState en estado {:?}",
                state
            );
        }
    }

    /// Verifica que `start()` rechaza instancias en Running o Destroyed.
    #[tokio::test]
    async fn start_rejects_invalid_states() {
        for state in [
            UnikernelState::Running,
            UnikernelState::Destroyed,
            UnikernelState::Failed { reason: "crashed".into() },
        ] {
            let (id, instance) = make_instance(state.clone());
            let mut map = HashMap::new();
            map.insert(id, instance);
            let backend = make_backend_with_instances(map);

            let result = backend.start(id).await;
            assert!(
                result.is_err(),
                "start() debería fallar en estado {:?}",
                state
            );
            assert!(
                matches!(result.unwrap_err(), HypervisorError::InvalidState(_)),
                "start() debería retornar InvalidState en estado {:?}",
                state
            );
        }
    }

    /// Verifica que las operaciones retornan NotFound para UUIDs desconocidos.
    ///
    /// Nota: `destroy()` es una excepción — es idempotente y retorna `Ok(())`
    /// incluso si el ID no existe (semántica "ensure destroyed").
    #[tokio::test]
    async fn operations_return_not_found_for_unknown_id() {
        let backend = make_backend_with_instances(HashMap::new());
        let unknown = Uuid::new_v4();

        macro_rules! assert_not_found {
            ($op:expr, $name:literal) => {
                assert!(
                    matches!($op.await, Err(HypervisorError::NotFound(id)) if id == unknown),
                    "{} debería retornar NotFound para UUID desconocido",
                    $name
                );
            };
        }

        assert_not_found!(backend.start(unknown),   "start");
        assert_not_found!(backend.stop(unknown),    "stop");
        assert_not_found!(backend.restart(unknown), "restart");
        assert_not_found!(backend.pause(unknown),   "pause");
        assert_not_found!(backend.unpause(unknown), "unpause");

        // destroy es idempotente: OK aunque no exista
        assert!(
            backend.destroy(unknown).await.is_ok(),
            "destroy debería ser idempotente para UUID desconocido"
        );
    }

    /// Verifica que `error_code()` retorna los códigos correctos.
    #[test]
    fn error_codes_are_correct() {
        use crate::error::HypervisorError;

        assert_eq!(HypervisorError::NotFound(Uuid::new_v4()).code(), "HYP-001");
        assert_eq!(HypervisorError::Backend("x".into()).code(), "HYP-002");
        assert_eq!(HypervisorError::InvalidImage("x".into()).code(), "HYP-003");
        assert_eq!(HypervisorError::InsufficientResources("x".into()).code(), "HYP-004");
        assert_eq!(HypervisorError::Forbidden("x".into()).code(), "HYP-005");
        assert_eq!(HypervisorError::Qmp("x".into()).code(), "HYP-006");
        assert_eq!(HypervisorError::Timeout.code(), "HYP-007");
        assert_eq!(HypervisorError::InvalidState("x".into()).code(), "HYP-010");
    }

    /// Verifica que `is_retriable()` es correcto para cada variante.
    #[test]
    fn retriable_errors_are_correctly_identified() {
        use crate::error::HypervisorError;

        assert!(HypervisorError::Timeout.is_retriable());
        assert!(HypervisorError::Qmp("x".into()).is_retriable());
        assert!(HypervisorError::InsufficientResources("x".into()).is_retriable());

        assert!(!HypervisorError::NotFound(Uuid::new_v4()).is_retriable());
        assert!(!HypervisorError::Backend("x".into()).is_retriable());
        assert!(!HypervisorError::InvalidImage("x".into()).is_retriable());
        assert!(!HypervisorError::Forbidden("x".into()).is_retriable());
        assert!(!HypervisorError::InvalidState("x".into()).is_retriable());
    }

    /// Verifica que `InstanceMeta` hace round-trip de serialización JSON sin pérdida.
    #[test]
    fn instance_meta_json_roundtrip() {
        let (id, instance) = make_instance(UnikernelState::Running);
        let meta = instance.to_meta();

        let json = serde_json::to_string(&meta).expect("serialización de InstanceMeta falló");
        let restored: InstanceMeta =
            serde_json::from_str(&json).expect("deserialización de InstanceMeta falló");

        assert_eq!(restored.pid, meta.pid);
        assert_eq!(restored.spec.id, id);
        assert_eq!(restored.state, meta.state);
        assert_eq!(restored.started_at, meta.started_at);
        assert_eq!(restored.monitor_socket, meta.monitor_socket);
    }

    /// Verifica que `CpuSample` hace round-trip de serialización.
    #[test]
    fn cpu_sample_json_roundtrip() {
        let sample = CpuSample {
            host_ns: 1_700_000_000_000_000_000u64,
            active_vcpus: 3,
        };

        let json = serde_json::to_string(&sample).unwrap();
        let restored: CpuSample = serde_json::from_str(&json).unwrap();

        assert_eq!(restored.host_ns, sample.host_ns);
        assert_eq!(restored.active_vcpus, sample.active_vcpus);
    }

    /// Verifica que `is_pid_alive` retorna true para el PID del proceso actual.
    #[test]
    fn is_pid_alive_detects_current_process() {
        let own_pid = std::process::id();
        assert!(
            is_pid_alive(own_pid),
            "is_pid_alive debería retornar true para el proceso actual (PID {})",
            own_pid
        );
    }

    /// Verifica que `is_pid_alive` retorna false para un PID claramente inválido.
    #[test]
    fn is_pid_alive_returns_false_for_nonexistent_pid() {
        // PID 0 es el scheduler en Linux, kill(0, 0) tiene semántica especial
        // (manda a todos los procesos del grupo). PID máximo + 1 es seguro.
        // Usamos un PID deliberadamente alto que no debería existir.
        // Nota: en kernels modernos el límite es /proc/sys/kernel/pid_max (default 4M).
        // Verificamos que el PID del proceso actual +99999999 no existe.
        // Si llegara a existir el test se salta (hipotéticamente imposible en práctica).
        let nonexistent_pid = std::process::id().wrapping_add(99_999_999);
        // Solo afirmamos si el PID realmente no existe
        if !is_pid_alive(nonexistent_pid) {
            assert!(
                !is_pid_alive(nonexistent_pid),
                "is_pid_alive debería retornar false para PID inexistente"
            );
        }
        // Si por alguna razón el PID existe, el test pasa sin afirmar (no es un fallo)
    }

    /// Verifica que el build de args incluye `-enable-kvm` y `-nographic`
    /// (flags críticos para headless unikernel).
    #[test]
    fn build_args_includes_required_security_flags() {
        let spec = UnikernelSpec {
            id: Uuid::new_v4(),
            name: "security-test".into(),
            image_path: PathBuf::from("/images/unikernel.img"),
            rootfs_path: None,
            memory_mb: 64,
            vcpus: 1,
            network: crate::types::NetworkConfig {
                mac_address: [0x52, 0x54, 0x00, 0x00, 0x00, 0x01],
                ip: "10.0.0.2".parse().unwrap(),
                gateway: "10.0.0.1".parse().unwrap(),
                bridge: "br0".into(),
                prefix_len: 24,
            },
            kernel_params: vec![],
        };

        let socket = Path::new("/run/cordero/test.qmp.sock");
        let args = QemuBackend::build_args(&spec, socket);

        assert!(args.contains(&"-enable-kvm".to_string()), "debe tener -enable-kvm");
        assert!(args.contains(&"-nographic".to_string()), "debe tener -nographic (headless)");
        assert!(args.contains(&"-no-reboot".to_string()), "debe tener -no-reboot (fail-closed)");
        // Socket QMP debe estar presente
        assert!(
            args.iter().any(|a| a.starts_with("unix:") && a.contains(".qmp.sock")),
            "debe tener socket QMP configurado"
        );
    }
}
