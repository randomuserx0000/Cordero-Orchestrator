//! Trait principal que deben implementar todos los backends de hipervisor.

use async_trait::async_trait;
use uuid::Uuid;

use crate::error::HypervisorError;
use crate::types::{UnikernelMetrics, UnikernelSpec, UnikernelState};

/// Contrato que todo backend de hipervisor debe cumplir.
///
/// Implementaciones actuales:
/// - [`crate::qemu::QemuBackend`] — KVM/QEMU via QMP
///
/// Implementaciones previstas:
/// - `XenBackend` — Xen via libxl
/// - `Solo5Backend` — Solo5 tender (hvt, spt)
///
/// # Modelo de ciclo de vida
///
/// ```text
///  deploy()
///    │
///    ▼
///  Created ──start()──► Running ──pause()──► Paused
///                         │                    │
///                       stop()              unpause()
///                         │                    │
///                         ▼                    ▼
///                       Stopped ◄────────── Running
///                         │
///                      destroy()
///                         │
///                         ▼
///                       Destroyed
///
///  Cualquier estado ──► Failed  (detección via watchdog o QMP error)
/// ```
#[async_trait]
pub trait HypervisorBackend: Send + Sync {
    /// Carga la imagen y crea la VM. No la arranca.
    async fn deploy(&self, spec: &UnikernelSpec) -> Result<Uuid, HypervisorError>;

    /// Arranca una VM previamente desplegada.
    ///
    /// Transición válida: `Created | Stopped | Paused` → `Running`.
    async fn start(&self, id: Uuid) -> Result<(), HypervisorError>;

    /// Envía un apagado limpio al unikernel (system_powerdown via QMP).
    ///
    /// Transición válida: `Running | Paused` → `Stopped`.
    async fn stop(&self, id: Uuid) -> Result<(), HypervisorError>;

    /// Para y vuelve a arrancar la VM (system_reset via QMP).
    ///
    /// Transición válida: `Running` → `Running`.
    async fn restart(&self, id: Uuid) -> Result<(), HypervisorError>;

    /// Apaga y libera todos los recursos de la VM.
    ///
    /// Transición válida: cualquier estado → `Destroyed`.
    async fn destroy(&self, id: Uuid) -> Result<(), HypervisorError>;

    /// Pausa la ejecución de la VM (RAM preservada, CPU detenida).
    ///
    /// Usa el comando QMP `stop`. El proceso QEMU permanece vivo pero
    /// los vCPUs no ejecutan instrucciones hasta que se llame `unpause()`.
    ///
    /// # Casos de uso en seguridad
    /// - Congelar un unikernel bajo análisis forense sin perder estado de memoria.
    /// - Reducir ruido de CPU durante capturas de red pasivas.
    /// - Implementar checkpointing de estado para reproducibilidad de ataques.
    ///
    /// Transición válida: `Running` → `Paused`.
    async fn pause(&self, id: Uuid) -> Result<(), HypervisorError>;

    /// Reanuda la ejecución de una VM pausada.
    ///
    /// Usa el comando QMP `cont`. Equivalente a `start()` desde `Paused`.
    ///
    /// Transición válida: `Paused` → `Running`.
    async fn unpause(&self, id: Uuid) -> Result<(), HypervisorError>;

    /// Consulta el estado actual del ciclo de vida.
    async fn state(&self, id: Uuid) -> Result<UnikernelState, HypervisorError>;

    /// Obtiene métricas en tiempo real (CPU, RAM, red).
    async fn metrics(&self, id: Uuid) -> Result<UnikernelMetrics, HypervisorError>;

    /// Nombre legible del backend para logging.
    fn backend_name(&self) -> &'static str;
}
