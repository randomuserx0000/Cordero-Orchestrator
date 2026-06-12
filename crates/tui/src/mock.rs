//! Backend simulado para demostración del TUI sin infraestructura QEMU.
//!
//! Este software está destinado exclusivamente a investigación de seguridad
//! autorizada y operaciones defensivas. Los usuarios deben tener autorización
//! explícita antes de desplegarlo en cualquier sistema objetivo.
//!
//! # Modelo de amenazas (MockBackend)
//!
//! Este módulo NO realiza ninguna operación privilegiada. Todos los datos son
//! ficticios y viven únicamente en memoria. No abre sockets, no hace fork de
//! procesos, no escribe en disco. Su superficie de ataque es cero.
//!
//! # Nota de seguridad
//! El flag `--real` activa QemuBackend que sí requiere privilegios. Este
//! backend mock es el modo por defecto para limitar la superficie de ataque
//! durante evaluaciones y demos.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use tokio::sync::RwLock;
use uuid::Uuid;

use cordero_hypervisor::backend::HypervisorBackend;
use cordero_hypervisor::error::HypervisorError;
use cordero_hypervisor::types::{NetworkConfig, UnikernelMetrics, UnikernelSpec, UnikernelState};

/// Entrada interna del mock para una instancia.
#[derive(Debug, Clone)]
struct MockInstance {
    spec: UnikernelSpec,
    state: UnikernelState,
    /// Segundos de uptime acumulados (incrementa en cada llamada a metrics).
    uptime_base: u64,
    /// Epoch Unix del arranque simulado.
    started_at: u64,
}

/// Tick global para variar métricas entre llamadas.
static TICK: AtomicU64 = AtomicU64::new(0);

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Construye las 4 instancias de demostración al inicio.
fn seed_instances() -> HashMap<Uuid, MockInstance> {
    let mut map = HashMap::new();

    let instances = vec![
        (
            "dns-resolver",
            UnikernelState::Running,
            "10.0.0.10",
            "10.0.0.1",
            512u64,
            2u32,
            300u64,
        ),
        (
            "http-honeypot",
            UnikernelState::Paused,
            "10.0.0.11",
            "10.0.0.1",
            256,
            1,
            1800,
        ),
        (
            "ids-sensor",
            UnikernelState::Running,
            "10.0.0.12",
            "10.0.0.1",
            1024,
            4,
            7200,
        ),
        (
            "sandbox-analysis",
            UnikernelState::Failed {
                reason: "segfault en offset 0x4041c0".to_string(),
            },
            "10.0.0.13",
            "10.0.0.1",
            512,
            2,
            0,
        ),
    ];

    let base_mac: [[u8; 6]; 4] = [
        [0x52, 0x54, 0x00, 0xAA, 0xBB, 0x01],
        [0x52, 0x54, 0x00, 0xAA, 0xBB, 0x02],
        [0x52, 0x54, 0x00, 0xAA, 0xBB, 0x03],
        [0x52, 0x54, 0x00, 0xAA, 0xBB, 0x04],
    ];

    for (i, (name, state, ip_str, gw_str, mem, vcpus, uptime)) in
        instances.into_iter().enumerate()
    {
        let id = Uuid::new_v4();
        let ip: IpAddr = ip_str.parse().unwrap();
        let gw: IpAddr = gw_str.parse().unwrap();

        let spec = UnikernelSpec {
            id,
            name: name.to_string(),
            image_path: PathBuf::from(format!("/var/lib/cordero/images/{}.ukl", name)),
            rootfs_path: None,
            memory_mb: mem,
            vcpus,
            network: NetworkConfig {
                mac_address: base_mac[i],
                ip,
                gateway: gw,
                bridge: "virbr0".to_string(),
                prefix_len: 24,
            },
            kernel_params: vec![
                format!("--name={}", name),
                "--log=json".to_string(),
            ],
        };

        map.insert(
            id,
            MockInstance {
                spec,
                state,
                uptime_base: uptime,
                started_at: now_secs().saturating_sub(uptime),
            },
        );
    }

    map
}

/// Backend de simulación — no requiere QEMU ni privilegios de root.
pub struct MockBackend {
    instances: Arc<RwLock<HashMap<Uuid, MockInstance>>>,
}

impl MockBackend {
    pub fn new() -> Self {
        Self {
            instances: Arc::new(RwLock::new(seed_instances())),
        }
    }

    /// Devuelve los UUIDs de todas las instancias registradas.
    #[allow(dead_code)]
    pub async fn list_ids(&self) -> Vec<Uuid> {
        self.instances.read().await.keys().copied().collect()
    }

    /// Devuelve los specs de todas las instancias para poblar el dashboard.
    pub async fn list_specs(&self) -> Vec<UnikernelSpec> {
        self.instances
            .read()
            .await
            .values()
            .map(|inst| inst.spec.clone())
            .collect()
    }
}

#[async_trait]
impl HypervisorBackend for MockBackend {
    async fn deploy(&self, spec: &UnikernelSpec) -> Result<Uuid, HypervisorError> {
        let mut guard = self.instances.write().await;
        let id = spec.id;
        guard.insert(
            id,
            MockInstance {
                spec: spec.clone(),
                state: UnikernelState::Created,
                uptime_base: 0,
                started_at: 0,
            },
        );
        Ok(id)
    }

    async fn start(&self, id: Uuid) -> Result<(), HypervisorError> {
        let mut guard = self.instances.write().await;
        let inst = guard
            .get_mut(&id)
            .ok_or(HypervisorError::NotFound(id))?;
        match &inst.state {
            UnikernelState::Created
            | UnikernelState::Stopped
            | UnikernelState::Paused => {
                inst.state = UnikernelState::Running;
                inst.started_at = now_secs();
                Ok(())
            }
            UnikernelState::Running => Err(HypervisorError::InvalidState(
                "ya está en Running".to_string(),
            )),
            other => Err(HypervisorError::InvalidState(format!(
                "no se puede iniciar desde {:?}",
                other
            ))),
        }
    }

    async fn stop(&self, id: Uuid) -> Result<(), HypervisorError> {
        let mut guard = self.instances.write().await;
        let inst = guard
            .get_mut(&id)
            .ok_or(HypervisorError::NotFound(id))?;
        match &inst.state {
            UnikernelState::Running | UnikernelState::Paused => {
                inst.state = UnikernelState::Stopped;
                inst.uptime_base = now_secs().saturating_sub(inst.started_at);
                Ok(())
            }
            other => Err(HypervisorError::InvalidState(format!(
                "no se puede detener desde {:?}",
                other
            ))),
        }
    }

    async fn restart(&self, id: Uuid) -> Result<(), HypervisorError> {
        let mut guard = self.instances.write().await;
        let inst = guard
            .get_mut(&id)
            .ok_or(HypervisorError::NotFound(id))?;
        if inst.state != UnikernelState::Running {
            return Err(HypervisorError::InvalidState(
                "restart solo válido desde Running".to_string(),
            ));
        }
        inst.started_at = now_secs();
        Ok(())
    }

    async fn destroy(&self, id: Uuid) -> Result<(), HypervisorError> {
        let mut guard = self.instances.write().await;
        let inst = guard
            .get_mut(&id)
            .ok_or(HypervisorError::NotFound(id))?;
        inst.state = UnikernelState::Destroyed;
        Ok(())
    }

    async fn pause(&self, id: Uuid) -> Result<(), HypervisorError> {
        let mut guard = self.instances.write().await;
        let inst = guard
            .get_mut(&id)
            .ok_or(HypervisorError::NotFound(id))?;
        if inst.state != UnikernelState::Running {
            return Err(HypervisorError::InvalidState(
                "pause solo válido desde Running".to_string(),
            ));
        }
        inst.state = UnikernelState::Paused;
        Ok(())
    }

    async fn unpause(&self, id: Uuid) -> Result<(), HypervisorError> {
        let mut guard = self.instances.write().await;
        let inst = guard
            .get_mut(&id)
            .ok_or(HypervisorError::NotFound(id))?;
        if inst.state != UnikernelState::Paused {
            return Err(HypervisorError::InvalidState(
                "unpause solo válido desde Paused".to_string(),
            ));
        }
        inst.state = UnikernelState::Running;
        Ok(())
    }

    async fn state(&self, id: Uuid) -> Result<UnikernelState, HypervisorError> {
        let guard = self.instances.read().await;
        let inst = guard.get(&id).ok_or(HypervisorError::NotFound(id))?;
        Ok(inst.state.clone())
    }

    async fn metrics(&self, id: Uuid) -> Result<UnikernelMetrics, HypervisorError> {
        let tick = TICK.fetch_add(1, Ordering::Relaxed);
        let guard = self.instances.read().await;
        let inst = guard.get(&id).ok_or(HypervisorError::NotFound(id))?;

        // Variar ligeramente CPU y red para que el dashboard parezca vivo
        let cpu = match &inst.state {
            UnikernelState::Running => {
                let base = (id.as_u128() % 40) as f64 + 5.0;
                base + ((tick % 10) as f64 * 0.7)
            }
            UnikernelState::Paused => 0.0,
            _ => 0.0,
        };

        let mem_used = match &inst.state {
            UnikernelState::Running | UnikernelState::Paused => {
                let base_pct = 0.35 + ((id.as_u128() % 30) as f64 / 100.0);
                (inst.spec.memory_mb * 1024 * 1024) as f64 * base_pct
            }
            _ => 0.0,
        } as u64;

        let uptime = if inst.started_at > 0 {
            now_secs().saturating_sub(inst.started_at)
        } else {
            0
        };

        Ok(UnikernelMetrics {
            id,
            cpu_percent: cpu,
            memory_used_bytes: mem_used,
            memory_limit_bytes: inst.spec.memory_mb * 1024 * 1024,
            net_rx_bytes: (tick * 1024 * 3) % (1024 * 1024 * 512),
            net_tx_bytes: (tick * 512) % (1024 * 1024 * 128),
            uptime_secs: uptime,
            sampled_at: now_secs(),
        })
    }

    fn backend_name(&self) -> &'static str {
        "mock"
    }
}
