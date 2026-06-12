//! cordero-hypervisor — Abstracción sobre backends de hipervisor para unikernels.
//!
//! Este software está destinado exclusivamente a investigación de seguridad
//! autorizada y operaciones defensivas. Los usuarios deben tener autorización
//! explícita antes de desplegarlo en cualquier sistema objetivo.

pub mod backend;
pub mod qemu;
pub mod error;
pub mod types;

pub use backend::HypervisorBackend;
pub use error::HypervisorError;
pub use types::{NetworkConfig, UnikernelMetrics, UnikernelSpec, UnikernelState};
