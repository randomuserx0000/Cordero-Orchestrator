//! Tipos compartidos entre todos los backends de hipervisor.

use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::PathBuf;
use uuid::Uuid;

/// Estado del ciclo de vida de un unikernel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnikernelState {
    /// Registrado pero no arrancado todavía.
    Created,
    /// En ejecución y respondiendo health checks.
    Running,
    /// Pausado (RAM preservada, CPU detenida).
    Paused,
    /// Apagado limpiamente.
    Stopped,
    /// Terminó de forma inesperada.
    Failed { reason: String },
    /// Recursos liberados — instancia no recuperable.
    Destroyed,
}

/// Configuración de red asignada a un unikernel.
///
/// Los unikernels no tienen stack de red del host — se les
/// asigna una interfaz virtio-net conectada a un bridge.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConfig {
    /// Dirección MAC de la interfaz virtual (generada por el orquestador).
    pub mac_address: [u8; 6],
    /// IP estática asignada al unikernel.
    pub ip: IpAddr,
    /// Gateway de la red virtual.
    pub gateway: IpAddr,
    /// Bridge de red del host al que conectar (e.g. "virbr0", "br0").
    pub bridge: String,
    /// Máscara de red en notación CIDR (e.g. 24).
    pub prefix_len: u8,
}

impl NetworkConfig {
    /// Formatea la MAC como string para QEMU.
    pub fn mac_string(&self) -> String {
        let m = &self.mac_address;
        format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            m[0], m[1], m[2], m[3], m[4], m[5]
        )
    }
}

/// Especificación completa de un unikernel a desplegar.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnikernelSpec {
    /// Identificador único asignado por el orquestador.
    pub id: Uuid,
    /// Nombre legible — solo alfanumérico y guiones, máx 64 chars.
    pub name: String,
    /// Ruta a la imagen del unikernel (.img, .ukl, .elf).
    pub image_path: PathBuf,
    /// Ruta al rootfs (imagen de disco de bloque).
    ///
    /// - `None` = sin rootfs (modo QEMU directo — el unikernel es un kernel monolítico).
    /// - `Some(path)` = con rootfs (modo Firecracker — se monta como drive de bloque
    ///   raíz, `is_root_device = true`, `is_read_only = true`).
    ///
    /// Firecracker requiere este campo; `deploy()` retorna `InvalidImage` si es `None`.
    pub rootfs_path: Option<PathBuf>,
    /// RAM asignada en megabytes.
    pub memory_mb: u64,
    /// Número de vCPUs.
    pub vcpus: u32,
    /// Configuración de red.
    pub network: NetworkConfig,
    /// Parámetros de arranque pasados al kernel del unikernel.
    pub kernel_params: Vec<String>,
}

/// Métricas en tiempo real de un unikernel — equivalente a `docker stats`.
///
/// Obtenidas via QMP (QEMU Machine Protocol) sin necesidad de
/// acceder al interior del unikernel (no hay shell ni agente).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnikernelMetrics {
    pub id: Uuid,
    /// Porcentaje de CPU utilizado (0.0 – 100.0 * vcpus).
    pub cpu_percent: f64,
    /// Bytes de RAM usados actualmente.
    pub memory_used_bytes: u64,
    /// Límite de RAM configurado.
    pub memory_limit_bytes: u64,
    /// Bytes recibidos por la interfaz de red desde el arranque.
    pub net_rx_bytes: u64,
    /// Bytes enviados por la interfaz de red desde el arranque.
    pub net_tx_bytes: u64,
    /// Segundos desde el arranque del unikernel.
    pub uptime_secs: u64,
    /// Timestamp Unix del momento de la muestra.
    pub sampled_at: u64,
}
