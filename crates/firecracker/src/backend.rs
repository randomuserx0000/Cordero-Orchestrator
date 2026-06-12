//! Implementación de `HypervisorBackend` para Firecracker.
//!
//! Este software está destinado exclusivamente a investigación de seguridad
//! autorizada y operaciones defensivas. Los usuarios deben tener autorización
//! explícita antes de desplegarlo en cualquier sistema objetivo.
//!
//! # Arquitectura
//!
//! Cada microVM Firecracker se controla a través de su proceso `firecracker`
//! lanzado con `--api-sock /run/cordero/<id>.fc.sock`. La comunicación con
//! el proceso se hace exclusivamente via la API REST sobre ese socket Unix.
//!
//! ## Ciclo de vida
//!
//! ```text
//!  deploy()
//!    │ 1. Lanzar proceso firecracker con --api-sock
//!    │ 2. Crear interfaz TAP
//!    │ 3. Configurar via API: machine-config, boot-source, drives, network
//!    ▼
//!  Created (proceso vivo, sin arrancar)
//!    │
//!  start() → PUT /actions {"action_type":"InstanceStart"}
//!    ▼
//!  Running
//!    │         │
//!  pause()   stop()
//!    │         │
//!    ▼         ▼
//!  Paused   Stopped
//!    │
//!  unpause()
//!    │
//!    ▼
//!  Running
//!
//!  destroy() → SIGTERM + limpieza TAP + limpieza socket + limpieza meta
//! ```
//!
//! ## Métricas
//!
//! Firecracker no expone métricas de CPU/RAM directamente via su API REST.
//! Se leen de procfs:
//! - **CPU**: `/proc/<pid>/stat` — campos utime+stime con delta entre llamadas.
//! - **RAM**: `/proc/<pid>/status` — campo VmRSS.
//! - **Red**: `/sys/class/net/<tap>/statistics/rx_bytes` y `tx_bytes`.
//!
//! ## Persistencia
//!
//! Los metadatos de cada instancia se serializan a
//! `/run/cordero/<id>.fc.meta.json` con escritura atómica (rename).
//! Al inicializar, `load_persisted_instances()` reconstruye el HashMap
//! verificando que el PID del proceso Firecracker siga vivo.
//!
//! # Modelo de amenazas (STRIDE)
//!
//! - **Spoofing**: Socket Unix con permisos 0600; solo el orquestador accede.
//! - **Tampering**: Los metadatos en disco usan rename atómico; nunca escritura parcial.
//! - **Repudiation**: Cada operación se loguea con tracing (id, operación, resultado).
//! - **Information Disclosure**: stdin/stdout/stderr de Firecracker → /dev/null.
//! - **Denial of Service**: Timeout 5s en todas las llamadas a la API.
//! - **Elevation of Privilege**: Comandos `ip` via Vec de args — sin shell, sin `sh -c`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::process::Command;
use tokio::sync::RwLock;
use tracing::{debug, info, warn};
use uuid::Uuid;

use cordero_hypervisor::backend::HypervisorBackend;
use cordero_hypervisor::error::HypervisorError;
use cordero_hypervisor::types::{UnikernelMetrics, UnikernelSpec, UnikernelState};

use crate::api::{FcApiClient, FirecrackerApiError};
use crate::tap::{create_tap, destroy_tap, tap_name_for_id};

/// Directorio runtime — sockets, metadatos y PIDs.
const RUNTIME_DIR: &str = "/run/cordero";

/// Tiempo máximo esperando que el socket de Firecracker aparezca tras el spawn.
const FC_STARTUP_TIMEOUT: Duration = Duration::from_secs(5);

/// Intervalo de polling al esperar el socket.
const FC_SOCKET_POLL_MS: u64 = 50;

// ─── Estructuras de estado interno ───────────────────────────────────────────

/// Metadatos serializables de una instancia Firecracker — persisten en disco.
///
/// Permite reconstruir el estado lógico tras reiniciar el orquestador,
/// siempre que el proceso Firecracker siga corriendo (verificado via PID).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct FcInstanceMeta {
    pid: u32,
    socket_path: PathBuf,
    tap_name: String,
    spec: UnikernelSpec,
    state: UnikernelState,
    started_at: u64,
}

/// Estado en memoria de una instancia Firecracker gestionada.
#[derive(Debug)]
struct FcInstance {
    /// PID del proceso `firecracker` en el host.
    pid: u32,
    /// Path al socket Unix de la API REST de Firecracker.
    socket_path: PathBuf,
    /// Nombre de la interfaz TAP asociada a esta instancia.
    tap_name: String,
    /// Especificación original.
    spec: UnikernelSpec,
    /// Estado lógico del ciclo de vida.
    state: UnikernelState,
    /// Timestamp Unix del arranque (deploy, no start).
    started_at: u64,
    /// Última muestra de CPU para calcular delta utime+stime.
    last_cpu_sample: Option<CpuSample>,
}

impl FcInstance {
    fn to_meta(&self) -> FcInstanceMeta {
        FcInstanceMeta {
            pid: self.pid,
            socket_path: self.socket_path.clone(),
            tap_name: self.tap_name.clone(),
            spec: self.spec.clone(),
            state: self.state.clone(),
            started_at: self.started_at,
        }
    }
}

/// Snapshot de CPU para calcular delta entre muestras sucesivas.
#[derive(Debug, Clone)]
struct CpuSample {
    /// Timestamp Unix en nanosegundos (monótono del host).
    host_ns: u64,
    /// utime + stime del proceso leídos de /proc/<pid>/stat.
    cpu_ticks: u64,
}

// ─── Backend principal ────────────────────────────────────────────────────────

/// Backend de hipervisor basado en Firecracker.
///
/// Thread-safe: el mapa de instancias está protegido por `RwLock`.
///
/// # Ejemplo de uso
///
/// ```no_run
/// use cordero_firecracker::FirecrackerBackend;
/// use cordero_hypervisor::backend::HypervisorBackend;
///
/// # async fn example() {
/// let backend = FirecrackerBackend::new("/usr/bin/firecracker");
/// // Cargar instancias persistidas de runs anteriores
/// let recovered = backend.load_persisted_instances().await;
/// # }
/// ```
pub struct FirecrackerBackend {
    /// Path al binario `firecracker` en el host.
    firecracker_binary: PathBuf,
    /// Mapa de instancias activas.
    instances: Arc<RwLock<HashMap<Uuid, FcInstance>>>,
}

impl FirecrackerBackend {
    /// Crea un nuevo backend Firecracker.
    ///
    /// No verifica que el binario exista en este punto; la verificación
    /// se hace en `deploy()` para separar construcción de validación.
    pub fn new(firecracker_binary: impl Into<PathBuf>) -> Self {
        Self {
            firecracker_binary: firecracker_binary.into(),
            instances: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    // ── Helpers de persistencia ──────────────────────────────────────────────

    fn meta_path(id: Uuid) -> PathBuf {
        PathBuf::from(RUNTIME_DIR).join(format!("{}.fc.meta.json", id))
    }

    /// Persiste metadatos de instancia atómicamente (tmp + rename).
    ///
    /// Errores de escritura se loguean como warning pero no propagan:
    /// la persistencia es best-effort; el estado en memoria es autoritativo.
    async fn persist_instance(id: Uuid, meta: &FcInstanceMeta) {
        let path = Self::meta_path(id);
        let tmp_path = PathBuf::from(format!("{}.tmp", path.display()));

        let json = match serde_json::to_vec_pretty(meta) {
            Ok(j) => j,
            Err(e) => {
                warn!(id = %id, error = %e, "no se pudo serializar metadatos Firecracker");
                return;
            }
        };

        if let Err(e) = tokio::fs::write(&tmp_path, &json).await {
            warn!(id = %id, error = %e, path = %tmp_path.display(), "fallo escribiendo metadatos FC tmp");
            return;
        }

        if let Err(e) = tokio::fs::rename(&tmp_path, &path).await {
            warn!(id = %id, error = %e, "fallo en rename atómico de metadatos FC");
            let _ = tokio::fs::remove_file(&tmp_path).await;
        } else {
            debug!(id = %id, path = %path.display(), "metadatos FC persistidos");
        }
    }

    async fn remove_persisted(id: Uuid) {
        let path = Self::meta_path(id);
        if let Err(e) = tokio::fs::remove_file(&path).await {
            debug!(id = %id, error = %e, "no se pudo eliminar metadatos FC (puede ser normal)");
        }
    }

    // ── Helpers de proceso ───────────────────────────────────────────────────

    /// Espera hasta que el socket de la API Firecracker esté disponible.
    async fn wait_for_socket(socket: &Path) -> Result<(), HypervisorError> {
        let deadline = tokio::time::Instant::now() + FC_STARTUP_TIMEOUT;
        loop {
            if socket.exists() {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(HypervisorError::Timeout);
            }
            tokio::time::sleep(Duration::from_millis(FC_SOCKET_POLL_MS)).await;
        }
    }

    /// Envía SIGTERM al PID de Firecracker.
    ///
    /// # Safety
    /// Solo se usa con PIDs de procesos que este proceso lanzó via
    /// `Command::spawn()`. SIGTERM permite cleanup antes de terminar.
    fn send_sigterm(pid: u32) {
        extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        // SAFETY: kill(pid, SIGTERM) es una syscall POSIX estándar.
        // El PID es de un proceso hijo lanzado por nosotros.
        // SIGTERM no es destructivo — el proceso puede ignorarlo o limpiarse.
        let ret = unsafe { kill(pid as i32, 15 /* SIGTERM */) };
        if ret != 0 {
            warn!(pid, "kill(SIGTERM) a proceso Firecracker falló");
        }
    }

    // ── Helpers de métricas ──────────────────────────────────────────────────

    /// Lee uso de RAM (VmRSS) de `/proc/<pid>/status`.
    ///
    /// VmRSS es la memoria residente real del proceso Firecracker en el host,
    /// lo que incluye la RAM de la microVM.
    ///
    /// # Modo de fallo
    /// Si el archivo no existe (proceso muerto) o no se puede parsear,
    /// retorna 0 sin propagar error (las métricas son best-effort).
    async fn read_proc_rss(pid: u32) -> u64 {
        let path = format!("/proc/{}/status", pid);
        let content = match tokio::fs::read_to_string(&path).await {
            Ok(c) => c,
            Err(e) => {
                debug!(pid, error = %e, "no se pudo leer /proc/<pid>/status");
                return 0;
            }
        };

        // Buscar línea "VmRSS:\t<valor> kB"
        for line in content.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                let trimmed = rest.trim();
                // El formato es "<número> kB"
                let kb_str = trimmed.split_whitespace().next().unwrap_or("0");
                let kb: u64 = kb_str.parse().unwrap_or(0);
                return kb * 1024; // convertir kB a bytes
            }
        }

        0
    }

    /// Lee contadores de CPU de `/proc/<pid>/stat` y calcula porcentaje.
    ///
    /// Campos de `/proc/<pid>/stat` usados:
    /// - Campo 14 (índice 13): `utime` — ticks de CPU en modo usuario
    /// - Campo 15 (índice 14): `stime` — ticks de CPU en modo kernel
    ///
    /// El porcentaje se calcula como delta entre dos muestras consecutivas
    /// dividido por los ticks de reloj del host en ese intervalo.
    ///
    /// # Implicaciones de seguridad
    /// `/proc/<pid>/stat` es read-only del kernel — no hay riesgo de
    /// inyección ni de modificación de estado del proceso.
    async fn read_cpu_percent(
        pid: u32,
        last_sample: Option<&CpuSample>,
    ) -> (f64, CpuSample) {
        let path = format!("/proc/{}/stat", pid);
        let content = tokio::fs::read_to_string(&path).await.unwrap_or_default();

        // El campo 2 puede contener espacios si el nombre del proceso tiene paréntesis.
        // Buscamos el último ')' y contamos desde ahí.
        let fields_start = content.rfind(')').map(|i| i + 2).unwrap_or(0);
        let fields: Vec<&str> = content[fields_start..].split_whitespace().collect();

        // utime es campo 14 (índice 11 desde fields_start) y stime campo 15 (12)
        let utime: u64 = fields.get(11).and_then(|s| s.parse().ok()).unwrap_or(0);
        let stime: u64 = fields.get(12).and_then(|s| s.parse().ok()).unwrap_or(0);
        let cpu_ticks = utime.saturating_add(stime);

        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;

        let new_sample = CpuSample {
            host_ns: now_ns,
            cpu_ticks,
        };

        let percent = match last_sample {
            None => 0.0, // primera muestra — no hay delta todavía
            Some(prev) => {
                let delta_ticks = cpu_ticks.saturating_sub(prev.cpu_ticks) as f64;
                let delta_ns = now_ns.saturating_sub(prev.host_ns) as f64;

                if delta_ns <= 0.0 {
                    0.0
                } else {
                    // USER_HZ es típicamente 100 (1 tick = 10ms = 10_000_000 ns)
                    const USER_HZ: f64 = 100.0;
                    let ticks_per_ns = USER_HZ / 1_000_000_000.0;
                    let available_ticks = delta_ns * ticks_per_ns;
                    (delta_ticks / available_ticks * 100.0).clamp(0.0, 100.0)
                }
            }
        };

        (percent, new_sample)
    }

    /// Lee estadísticas de red desde sysfs del TAP del host.
    async fn read_net_stats(tap_name: &str) -> (u64, u64) {
        let rx_path = format!("/sys/class/net/{}/statistics/rx_bytes", tap_name);
        let tx_path = format!("/sys/class/net/{}/statistics/tx_bytes", tap_name);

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

    // ── Persistencia de recuperación ─────────────────────────────────────────

    /// Carga instancias persistidas desde disco al inicializar el backend.
    ///
    /// Para cada `.fc.meta.json` en `RUNTIME_DIR`:
    /// 1. Deserializa los metadatos.
    /// 2. Verifica PID vivo via `kill(pid, 0)`.
    /// 3. Si vivo: reconstruye FcInstance en memoria.
    /// 4. Si muerto: elimina el archivo stale.
    pub async fn load_persisted_instances(&self) -> usize {
        let runtime_dir = PathBuf::from(RUNTIME_DIR);

        let mut read_dir = match tokio::fs::read_dir(&runtime_dir).await {
            Ok(rd) => rd,
            Err(e) => {
                debug!(error = %e, "directorio runtime FC no existe aún");
                return 0;
            }
        };

        let mut loaded = 0usize;

        loop {
            let entry = match read_dir.next_entry().await {
                Ok(Some(e)) => e,
                Ok(None) => break,
                Err(e) => {
                    warn!(error = %e, "error iterando directorio runtime FC");
                    continue;
                }
            };

            let path = entry.path();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");

            if !name.ends_with(".fc.meta.json") {
                continue;
            }

            let id_str = name.trim_end_matches(".fc.meta.json");
            let id = match Uuid::parse_str(id_str) {
                Ok(u) => u,
                Err(_) => {
                    warn!(file = %name, "nombre de metadatos FC inválido, ignorando");
                    continue;
                }
            };

            let content = match tokio::fs::read(&path).await {
                Ok(c) => c,
                Err(e) => {
                    warn!(id = %id, error = %e, "no se pudo leer metadatos FC");
                    continue;
                }
            };

            let meta: FcInstanceMeta = match serde_json::from_slice(&content) {
                Ok(m) => m,
                Err(e) => {
                    warn!(id = %id, error = %e, "metadatos FC corruptos, eliminando");
                    let _ = tokio::fs::remove_file(&path).await;
                    continue;
                }
            };

            if !is_pid_alive(meta.pid) {
                info!(id = %id, pid = meta.pid, "proceso Firecracker stale, limpiando");
                let _ = tokio::fs::remove_file(&path).await;
                continue;
            }

            self.instances.write().await.insert(
                id,
                FcInstance {
                    pid: meta.pid,
                    socket_path: meta.socket_path,
                    tap_name: meta.tap_name,
                    spec: meta.spec,
                    state: meta.state,
                    started_at: meta.started_at,
                    last_cpu_sample: None,
                },
            );

            loaded += 1;
            info!(id = %id, "instancia FC recuperada desde disco");
        }

        loaded
    }
}

#[async_trait]
impl HypervisorBackend for FirecrackerBackend {
    async fn deploy(&self, spec: &UnikernelSpec) -> Result<Uuid, HypervisorError> {
        // 1. Firecracker requiere rootfs — falla con InvalidImage si es None.
        //    Esta validación va primero: es puramente de datos y no requiere I/O,
        //    lo que facilita los tests unitarios sin necesidad de un binario real.
        let rootfs_path = spec.rootfs_path.as_ref().ok_or_else(|| {
            HypervisorError::InvalidImage(
                "Firecracker requiere rootfs_path en UnikernelSpec (Some(path)); \
                 modo QEMU directo (None) no es compatible con este backend"
                    .to_string(),
            )
        })?;

        // 2. Validar que el binario de Firecracker existe
        if !self.firecracker_binary.exists() {
            return Err(HypervisorError::InvalidImage(format!(
                "binario Firecracker no encontrado: {}",
                self.firecracker_binary.display()
            )));
        }

        // 3. Validar que los archivos existen
        if !spec.image_path.exists() {
            return Err(HypervisorError::InvalidImage(format!(
                "kernel no encontrado: {}",
                spec.image_path.display()
            )));
        }
        if !rootfs_path.exists() {
            return Err(HypervisorError::InvalidImage(format!(
                "rootfs no encontrado: {}",
                rootfs_path.display()
            )));
        }

        // 4. Verificar que no existe ya una instancia con este ID
        if self.instances.read().await.contains_key(&spec.id) {
            return Err(HypervisorError::Backend(format!(
                "instancia FC {} ya existe",
                spec.id
            )));
        }

        // 5. Preparar directorios y paths de runtime
        let runtime_dir = PathBuf::from(RUNTIME_DIR);
        tokio::fs::create_dir_all(&runtime_dir).await?;

        let socket_path = runtime_dir.join(format!("{}.fc.sock", spec.id));
        let tap_name = tap_name_for_id(spec.id);

        // 6. Lanzar proceso Firecracker con stdin/stdout/stderr en null
        debug!(
            id = %spec.id,
            binary = %self.firecracker_binary.display(),
            socket = %socket_path.display(),
            "lanzando proceso Firecracker"
        );

        let child = Command::new(&self.firecracker_binary)
            .args([
                "--api-sock",
                socket_path.to_str().unwrap_or_default(),
                "--id",
                &spec.id.to_string(),
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|e| HypervisorError::Backend(format!("spawn Firecracker: {}", e)))?;

        let pid = child.id().unwrap_or(0);
        debug!(id = %spec.id, pid, "proceso Firecracker lanzado");

        // 7. Esperar a que el socket esté disponible (timeout 5s)
        Self::wait_for_socket(&socket_path).await.map_err(|_| {
            // Si el socket no apareció, enviar SIGTERM al proceso huérfano
            Self::send_sigterm(pid);
            HypervisorError::Timeout
        })?;

        let api = FcApiClient::new(&socket_path);

        // 8. Configurar machine-config (vCPUs y RAM)
        let machine_config = json!({
            "vcpu_count": spec.vcpus,
            "mem_size_mib": spec.memory_mb,
            "smt": false,
        });
        api.put("/machine-config", &machine_config)
            .await
            .map_err(HypervisorError::from)?;

        // 9. Configurar boot-source (kernel + args)
        let boot_args = if spec.kernel_params.is_empty() {
            "console=ttyS0 reboot=k panic=1 pci=off".to_string()
        } else {
            spec.kernel_params.join(" ")
        };

        let boot_source = json!({
            "kernel_image_path": spec.image_path.to_string_lossy(),
            "boot_args": boot_args,
        });
        api.put("/boot-source", &boot_source)
            .await
            .map_err(HypervisorError::from)?;

        // 10. Configurar drive rootfs
        let drive = json!({
            "drive_id": "rootfs",
            "path_on_host": rootfs_path.to_string_lossy(),
            "is_root_device": true,
            "is_read_only": true,
        });
        api.put("/drives/rootfs", &drive)
            .await
            .map_err(HypervisorError::from)?;

        // 11. Crear interfaz TAP y conectar al bridge
        create_tap(&tap_name, &spec.network.bridge)
            .await
            .map_err(|e| HypervisorError::Backend(format!("crear TAP: {}", e)))?;

        // 12. Configurar red en Firecracker
        let mac = spec.network.mac_string();
        let net_iface = json!({
            "iface_id": "eth0",
            "guest_mac": mac,
            "host_dev_name": tap_name,
        });
        api.put("/network-interfaces/eth0", &net_iface)
            .await
            .map_err(|e| {
                // Cleanup TAP si falla la configuración de red
                let tap = tap_name.clone();
                tokio::spawn(async move {
                    let _ = destroy_tap(&tap).await;
                });
                HypervisorError::from(e)
            })?;

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // 13. Registrar instancia en memoria y persistir
        let instance = FcInstance {
            pid,
            socket_path: socket_path.clone(),
            tap_name: tap_name.clone(),
            spec: spec.clone(),
            state: UnikernelState::Created,
            started_at: now,
            last_cpu_sample: None,
        };
        let meta = instance.to_meta();
        self.instances.write().await.insert(spec.id, instance);
        Self::persist_instance(spec.id, &meta).await;

        info!(
            id = %spec.id,
            pid,
            tap = %tap_name,
            socket = %socket_path.display(),
            "microVM Firecracker desplegada"
        );

        Ok(spec.id)
    }

    async fn start(&self, id: Uuid) -> Result<(), HypervisorError> {
        let socket_path = {
            let instances = self.instances.read().await;
            let inst = instances.get(&id).ok_or(HypervisorError::NotFound(id))?;

            match &inst.state {
                UnikernelState::Running => {
                    return Err(HypervisorError::InvalidState(format!(
                        "instancia FC {} ya está en Running",
                        id
                    )));
                }
                UnikernelState::Destroyed => {
                    return Err(HypervisorError::InvalidState(format!(
                        "instancia FC {} está Destroyed",
                        id
                    )));
                }
                UnikernelState::Failed { reason } => {
                    return Err(HypervisorError::InvalidState(format!(
                        "instancia FC {} en Failed ({}), use deploy para recrear",
                        id, reason
                    )));
                }
                // Created — única transición válida a Running para Firecracker.
                // Firecracker no soporta reiniciar desde Stopped — requiere un
                // nuevo proceso. Desde Paused se usa unpause().
                UnikernelState::Stopped => {
                    return Err(HypervisorError::InvalidState(format!(
                        "instancia FC {} en Stopped — Firecracker no soporta reinicio \
                         desde Stopped sin destroy+deploy. Use destroy() y deploy() de nuevo.",
                        id
                    )));
                }
                _ => {}
            }
            inst.socket_path.clone()
        };

        let api = FcApiClient::new(&socket_path);
        api.put("/actions", &json!({"action_type": "InstanceStart"}))
            .await
            .map_err(HypervisorError::from)?;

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

        info!(id = %id, "microVM Firecracker iniciada");
        Ok(())
    }

    async fn stop(&self, id: Uuid) -> Result<(), HypervisorError> {
        let (socket_path, pid) = {
            let instances = self.instances.read().await;
            let inst = instances.get(&id).ok_or(HypervisorError::NotFound(id))?;

            match &inst.state {
                UnikernelState::Running | UnikernelState::Paused => {}
                other => {
                    return Err(HypervisorError::InvalidState(format!(
                        "no se puede detener instancia FC {} en estado {:?}",
                        id, other
                    )));
                }
            }

            (inst.socket_path.clone(), inst.pid)
        };

        // Intentar SendCtrlAltDel (apagado ACPI limpio en el guest)
        let api = FcApiClient::new(&socket_path);
        let result = api
            .put("/actions", &json!({"action_type": "SendCtrlAltDel"}))
            .await;

        match result {
            Ok(()) => {
                debug!(id = %id, "SendCtrlAltDel enviado a Firecracker");
            }
            Err(FirecrackerApiError::ApiError { .. }) => {
                // Firecracker puede rechazar SendCtrlAltDel si el kernel
                // del guest no tiene soporte ACPI. Fallback: SIGTERM.
                warn!(id = %id, "SendCtrlAltDel rechazado por Firecracker, usando SIGTERM");
                Self::send_sigterm(pid);
            }
            Err(e) => {
                warn!(id = %id, error = %e, "error enviando SendCtrlAltDel, usando SIGTERM");
                Self::send_sigterm(pid);
            }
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

        info!(id = %id, "microVM Firecracker detenida");
        Ok(())
    }

    async fn restart(&self, id: Uuid) -> Result<(), HypervisorError> {
        // Firecracker no tiene reset en caliente equivalente a QEMU system_reset.
        // La única forma de "reiniciar" es stop + destroy + deploy + start,
        // lo cual requiere el spec original. Limitamos a retornar Forbidden
        // para evitar lógica compleja que podría fallar parcialmente.
        //
        // ADR: Se decidió no implementar restart como stop+destroy+deploy porque:
        // 1. Requeriría reconstruir el spec desde el HashMap (estado mutable complejo).
        // 2. El tiempo de recreación es no determinista (depende del filesystem).
        // 3. En unikernels de seguridad, el restart debería ser explícito y auditado.
        let _ = self
            .instances
            .read()
            .await
            .get(&id)
            .ok_or(HypervisorError::NotFound(id))?;

        Err(HypervisorError::Forbidden(
            "Firecracker no soporta restart en caliente. Use destroy() + deploy() + start()."
                .to_string(),
        ))
    }

    async fn destroy(&self, id: Uuid) -> Result<(), HypervisorError> {
        let (pid, socket_path, tap_name) = {
            let instances = self.instances.read().await;
            let inst = instances.get(&id).ok_or(HypervisorError::NotFound(id))?;
            (inst.pid, inst.socket_path.clone(), inst.tap_name.clone())
        };

        // Enviar SIGTERM al proceso Firecracker
        Self::send_sigterm(pid);

        // Esperar brevemente a que el proceso termine
        tokio::time::sleep(Duration::from_millis(200)).await;

        // Destruir interfaz TAP
        if let Err(e) = destroy_tap(&tap_name).await {
            warn!(id = %id, tap = %tap_name, error = %e, "fallo destruyendo TAP (continuando)");
        }

        // Limpiar socket
        let _ = tokio::fs::remove_file(&socket_path).await;

        // Remover de HashMap y persistencia
        self.instances.write().await.remove(&id);
        Self::remove_persisted(id).await;

        info!(id = %id, tap = %tap_name, "microVM Firecracker destruida");
        Ok(())
    }

    async fn pause(&self, id: Uuid) -> Result<(), HypervisorError> {
        let socket_path = {
            let instances = self.instances.read().await;
            let inst = instances.get(&id).ok_or(HypervisorError::NotFound(id))?;

            if inst.state != UnikernelState::Running {
                return Err(HypervisorError::InvalidState(format!(
                    "no se puede pausar instancia FC {} en estado {:?}: requiere Running",
                    id, inst.state
                )));
            }
            inst.socket_path.clone()
        };

        let api = FcApiClient::new(&socket_path);
        api.patch("/vm", &json!({"state": "Paused"}))
            .await
            .map_err(HypervisorError::from)?;

        let meta = {
            let mut instances = self.instances.write().await;
            instances.entry(id).and_modify(|i| {
                i.state = UnikernelState::Paused;
                i.last_cpu_sample = None; // invalidar delta CPU durante pausa
            });
            instances.get(&id).map(|i| i.to_meta())
        };

        if let Some(m) = meta {
            Self::persist_instance(id, &m).await;
        }

        info!(id = %id, "microVM Firecracker pausada (RAM preservada, CPU detenida)");
        Ok(())
    }

    async fn unpause(&self, id: Uuid) -> Result<(), HypervisorError> {
        let socket_path = {
            let instances = self.instances.read().await;
            let inst = instances.get(&id).ok_or(HypervisorError::NotFound(id))?;

            if inst.state != UnikernelState::Paused {
                return Err(HypervisorError::InvalidState(format!(
                    "no se puede reanudar instancia FC {} en estado {:?}: requiere Paused",
                    id, inst.state
                )));
            }
            inst.socket_path.clone()
        };

        let api = FcApiClient::new(&socket_path);
        api.patch("/vm", &json!({"state": "Resumed"}))
            .await
            .map_err(HypervisorError::from)?;

        let meta = {
            let mut instances = self.instances.write().await;
            instances.entry(id).and_modify(|i| {
                i.state = UnikernelState::Running;
                i.last_cpu_sample = None; // resetear delta CPU post-resume
            });
            instances.get(&id).map(|i| i.to_meta())
        };

        if let Some(m) = meta {
            Self::persist_instance(id, &m).await;
        }

        info!(id = %id, "microVM Firecracker reanudada desde Paused");
        Ok(())
    }

    async fn state(&self, id: Uuid) -> Result<UnikernelState, HypervisorError> {
        let socket_path = {
            let instances = self.instances.read().await;
            let inst = instances.get(&id).ok_or(HypervisorError::NotFound(id))?;
            inst.socket_path.clone()
        };

        let api = FcApiClient::new(&socket_path);
        let resp = api.get("/").await;

        let new_state = match resp {
            Ok(v) => {
                // La API de Firecracker devuelve un objeto con campo "state"
                // en la respuesta de GET /
                let state_str = v["state"].as_str().unwrap_or("unknown");
                match state_str {
                    "Running"  => UnikernelState::Running,
                    "Paused"   => UnikernelState::Paused,
                    "NotStarted" => UnikernelState::Created,
                    other => UnikernelState::Failed {
                        reason: format!("estado Firecracker desconocido: {}", other),
                    },
                }
            }
            Err(FirecrackerApiError::SocketNotFound(_)) | Err(FirecrackerApiError::Timeout) => {
                UnikernelState::Failed {
                    reason: "socket Firecracker no responde — proceso posiblemente muerto".into(),
                }
            }
            Err(e) => return Err(HypervisorError::from(e)),
        };

        // Sincronizar estado en memoria si cambió
        let meta = {
            let mut instances = self.instances.write().await;
            if let Some(inst) = instances.get_mut(&id) {
                if inst.state != new_state {
                    info!(
                        id = %id,
                        old_state = ?inst.state,
                        new_state = ?new_state,
                        "estado FC actualizado desde API"
                    );
                    inst.state = new_state.clone();
                    Some(inst.to_meta())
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
        let (pid, tap_name, limit_bytes, started_at, last_sample) = {
            let instances = self.instances.read().await;
            let inst = instances.get(&id).ok_or(HypervisorError::NotFound(id))?;
            (
                inst.pid,
                inst.tap_name.clone(),
                inst.spec.memory_mb * 1024 * 1024,
                inst.started_at,
                inst.last_cpu_sample.clone(),
            )
        };

        // Leer métricas de procfs (no bloquean, son lecturas de archivos del kernel)
        let memory_used = Self::read_proc_rss(pid).await;
        let (cpu_percent, new_sample) = Self::read_cpu_percent(pid, last_sample.as_ref()).await;
        let (net_rx, net_tx) = Self::read_net_stats(&tap_name).await;

        // Almacenar nueva muestra CPU
        {
            let mut instances = self.instances.write().await;
            if let Some(inst) = instances.get_mut(&id) {
                inst.last_cpu_sample = Some(new_sample);
            }
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        Ok(UnikernelMetrics {
            id,
            cpu_percent,
            memory_used_bytes: memory_used,
            memory_limit_bytes: limit_bytes,
            net_rx_bytes: net_rx,
            net_tx_bytes: net_tx,
            uptime_secs: now.saturating_sub(started_at),
            sampled_at: now,
        })
    }

    fn backend_name(&self) -> &'static str {
        "firecracker"
    }
}

/// Verifica si un proceso con el PID dado está vivo usando `kill(pid, 0)`.
fn is_pid_alive(pid: u32) -> bool {
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    // SAFETY: kill(pid, 0) no envía señal — solo verifica existencia del proceso.
    // El PID viene de Command::spawn() — proceso hijo lanzado por nosotros.
    unsafe { kill(pid as i32, 0) == 0 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cordero_hypervisor::types::NetworkConfig;
    use std::net::IpAddr;

    fn make_test_spec(with_rootfs: bool) -> UnikernelSpec {
        UnikernelSpec {
            id: Uuid::new_v4(),
            name: "test-fc".into(),
            image_path: PathBuf::from("/boot/vmlinux"),
            rootfs_path: if with_rootfs {
                Some(PathBuf::from("/var/lib/cordero/rootfs.ext4"))
            } else {
                None
            },
            memory_mb: 128,
            vcpus: 1,
            network: NetworkConfig {
                mac_address: [0x52, 0x54, 0x00, 0xFC, 0x01, 0x02],
                ip: "10.0.0.10".parse::<IpAddr>().unwrap(),
                gateway: "10.0.0.1".parse::<IpAddr>().unwrap(),
                bridge: "br0".into(),
                prefix_len: 24,
            },
            kernel_params: vec!["console=ttyS0".into()],
        }
    }

    /// Verifica que deploy() falla con InvalidImage si rootfs_path es None.
    ///
    /// Este test no requiere un proceso Firecracker real — la validación
    /// se hace antes de cualquier operación de sistema.
    #[tokio::test]
    async fn deploy_requires_rootfs() {
        let backend = FirecrackerBackend::new("/usr/bin/firecracker");
        let spec = make_test_spec(false); // rootfs_path = None

        let result = backend.deploy(&spec).await;

        assert!(
            result.is_err(),
            "deploy() debe fallar cuando rootfs_path es None"
        );

        match result.unwrap_err() {
            HypervisorError::InvalidImage(msg) => {
                assert!(
                    msg.contains("rootfs_path"),
                    "mensaje de error debe mencionar rootfs_path: {}",
                    msg
                );
            }
            other => panic!(
                "deploy() debe retornar InvalidImage, no {:?}",
                other
            ),
        }
    }

    /// Verifica que el nombre del binario se almacena correctamente.
    #[test]
    fn backend_binary_path() {
        let backend = FirecrackerBackend::new("/usr/local/bin/firecracker");
        assert_eq!(
            backend.firecracker_binary,
            PathBuf::from("/usr/local/bin/firecracker")
        );
    }

    /// Verifica el nombre del backend para logging.
    #[test]
    fn backend_name_is_correct() {
        let backend = FirecrackerBackend::new("/usr/bin/firecracker");
        assert_eq!(backend.backend_name(), "firecracker");
    }

    /// Verifica que el HashMap de instancias empieza vacío.
    #[tokio::test]
    async fn instances_start_empty() {
        let backend = FirecrackerBackend::new("/usr/bin/firecracker");
        let instances = backend.instances.read().await;
        assert!(instances.is_empty());
    }

    /// Verifica que state() retorna NotFound para UUIDs desconocidos.
    #[tokio::test]
    async fn state_returns_not_found_for_unknown_id() {
        let backend = FirecrackerBackend::new("/usr/bin/firecracker");
        let unknown_id = Uuid::new_v4();

        let result = backend.state(unknown_id).await;
        assert!(matches!(result, Err(HypervisorError::NotFound(_))));
    }

    /// Verifica que metrics() retorna NotFound para UUIDs desconocidos.
    #[tokio::test]
    async fn metrics_returns_not_found_for_unknown_id() {
        let backend = FirecrackerBackend::new("/usr/bin/firecracker");
        let unknown_id = Uuid::new_v4();

        let result = backend.metrics(unknown_id).await;
        assert!(matches!(result, Err(HypervisorError::NotFound(_))));
    }

    /// Verifica que start() retorna NotFound para UUIDs desconocidos.
    #[tokio::test]
    async fn start_returns_not_found_for_unknown_id() {
        let backend = FirecrackerBackend::new("/usr/bin/firecracker");
        let result = backend.start(Uuid::new_v4()).await;
        assert!(matches!(result, Err(HypervisorError::NotFound(_))));
    }

    /// Verifica que restart() retorna Forbidden (Firecracker no tiene hot-restart).
    #[tokio::test]
    async fn restart_is_forbidden_always() {
        let backend = FirecrackerBackend::new("/usr/bin/firecracker");

        // Insertar una instancia ficticia para que no falle con NotFound
        let id = Uuid::new_v4();
        let spec = make_test_spec(true);
        backend.instances.write().await.insert(
            id,
            FcInstance {
                pid: 99999,
                socket_path: PathBuf::from(format!("/tmp/test-{}.fc.sock", id)),
                tap_name: tap_name_for_id(id),
                spec,
                state: UnikernelState::Running,
                started_at: 0,
                last_cpu_sample: None,
            },
        );

        let result = backend.restart(id).await;
        assert!(
            matches!(result, Err(HypervisorError::Forbidden(_))),
            "restart() debe retornar Forbidden en Firecracker"
        );
    }
}
