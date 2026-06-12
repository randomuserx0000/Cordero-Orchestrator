//! Tipos de error del crate hypervisor.
//!
//! # Matriz de errores
//!
//! | Código  | Variante               | Recuperable | Descripción                                    |
//! |---------|------------------------|-------------|------------------------------------------------|
//! | HYP-001 | NotFound               | No          | UUID no registrado en el orquestador           |
//! | HYP-002 | Backend                | No          | Error interno del backend (spawn, config)      |
//! | HYP-003 | InvalidImage           | No          | Imagen no existe o no es accesible             |
//! | HYP-004 | InsufficientResources  | Sí          | RAM/CPU insuficiente en el host                |
//! | HYP-005 | Forbidden              | No          | Operación no permitida en el contexto actual   |
//! | HYP-006 | Qmp                    | Sí          | Error de protocolo QMP (reintentar es seguro)  |
//! | HYP-007 | Timeout                | Sí          | Timeout de QMP (proceso puede seguir vivo)     |
//! | HYP-008 | Io                     | Situacional | Error de I/O del sistema operativo             |
//! | HYP-009 | Json                   | No          | Respuesta QMP malformada (bug o versión QEMU)  |
//! | HYP-010 | InvalidState           | No          | Transición de estado inválida en el ciclo de vida |

use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum HypervisorError {
    #[error("unikernel {0} no encontrado")]
    NotFound(Uuid),

    #[error("error de backend de hipervisor: {0}")]
    Backend(String),

    #[error("imagen inválida o no accesible: {0}")]
    InvalidImage(String),

    #[error("recursos insuficientes en el host: {0}")]
    InsufficientResources(String),

    #[error("operación no permitida: {0}")]
    Forbidden(String),

    #[error("error de QMP (QEMU Machine Protocol): {0}")]
    Qmp(String),

    #[error("timeout esperando respuesta del hipervisor")]
    Timeout,

    #[error("error de I/O: {0}")]
    Io(#[from] std::io::Error),

    #[error("error de serialización JSON: {0}")]
    Json(#[from] serde_json::Error),

    /// Transición de ciclo de vida inválida.
    ///
    /// Se produce cuando se intenta una operación sobre una instancia
    /// cuyo estado actual no la permite. Por ejemplo: `pause()` en una
    /// instancia `Stopped`, o `start()` en una `Running`.
    ///
    /// # Implicaciones de seguridad
    /// Este error es siempre determinista y nunca expone información
    /// sobre el estado interno más allá del estado actual de la instancia.
    #[error("transición de estado inválida: {0}")]
    InvalidState(String),
}

/// Códigos de error para logging estructurado y la matriz de errores.
impl HypervisorError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotFound(_)             => "HYP-001",
            Self::Backend(_)              => "HYP-002",
            Self::InvalidImage(_)         => "HYP-003",
            Self::InsufficientResources(_)=> "HYP-004",
            Self::Forbidden(_)            => "HYP-005",
            Self::Qmp(_)                  => "HYP-006",
            Self::Timeout                 => "HYP-007",
            Self::Io(_)                   => "HYP-008",
            Self::Json(_)                 => "HYP-009",
            Self::InvalidState(_)         => "HYP-010",
        }
    }

    /// Indica si el error es recuperable (el caller puede reintentar).
    pub fn is_retriable(&self) -> bool {
        matches!(self, Self::Timeout | Self::Qmp(_) | Self::InsufficientResources(_))
    }
}
