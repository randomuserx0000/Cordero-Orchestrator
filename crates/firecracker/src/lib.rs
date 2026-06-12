//! cordero-firecracker — Backend Firecracker para el orquestador Cordero.
//!
//! Este software está destinado exclusivamente a investigación de seguridad
//! autorizada y operaciones defensivas. Los usuarios deben tener autorización
//! explícita antes de desplegarlo en cualquier sistema objetivo.
//!
//! # Arquitectura
//!
//! Firecracker expone una API REST sobre Unix socket (HTTP/1.1). Este crate
//! implementa [`HypervisorBackend`] comunicándose exclusivamente via ese socket,
//! sin abrir ningún puerto TCP y sin invocar shells.
//!
//! ## Diferencias clave con QEMU/KVM
//!
//! | Aspecto          | QEMU/KVM (QMP)         | Firecracker (REST)           |
//! |------------------|------------------------|------------------------------|
//! | Protocolo        | JSON-RPC sobre Unix    | HTTP/1.1 sobre Unix          |
//! | Control red      | bridge-helper          | TAP manual (`ip` command)    |
//! | Rootfs           | Opcional               | Requerido (block device)     |
//! | Pause/Resume     | QMP `stop`/`cont`      | `PATCH /vm` (>= 1.0)         |
//! | Métricas CPU     | `query-cpus-fast`      | `/proc/<pid>/stat`           |
//!
//! # Módulos
//!
//! - [`api`] — Cliente HTTP/1.1 sobre Unix socket (sin TCP, sin reqwest).
//! - [`tap`] — Creación y destrucción de interfaces TAP via `ip(8)`.
//! - [`backend`] — `FirecrackerBackend` implementando `HypervisorBackend`.
//!
//! # Modelo de amenazas (STRIDE resumen)
//!
//! - **Spoofing**: El socket Unix tiene permisos 0600; solo root puede conectar.
//! - **Tampering**: Los metadatos se escriben atómicamente (rename); lecturas
//!   de `/proc` son read-only del kernel.
//! - **Repudiation**: Logging estructurado con tracing en cada operación.
//! - **Information Disclosure**: Stdin/stdout del proceso Firecracker en /dev/null.
//! - **Denial of Service**: Timeout de 5s en todas las llamadas a la API.
//! - **Elevation of Privilege**: `ip` se llama con args en Vec — sin shell.

pub mod api;
pub mod backend;
pub mod tap;

pub use backend::FirecrackerBackend;
