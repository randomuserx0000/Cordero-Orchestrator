//! Gestión de interfaces TAP para Firecracker.
//!
//! Este software está destinado exclusivamente a investigación de seguridad
//! autorizada y operaciones defensivas. Los usuarios deben tener autorización
//! explícita antes de desplegarlo en cualquier sistema objetivo.
//!
//! # Diseño de seguridad
//!
//! - NUNCA se usa shell (`sh -c`). Todos los comandos `ip` se invocan
//!   directamente via `Command::new("ip").args([...])`.
//! - Los nombres de interfaz TAP se generan internamente (nunca vienen de
//!   input externo directo) y se validan contra IFNAMSIZ (<=15 chars).
//! - Fail-closed: si cualquier paso de `create_tap` falla, se intenta
//!   destruir la interfaz parcialmente creada para evitar leak de recursos.
//!
//! # Convención de nombres
//!
//! `fc-<8 chars hex del UUID>` — por ejemplo `fc-a1b2c3d4`.
//! Longitud: 2 + 1 + 8 = 11 caracteres < IFNAMSIZ (16).
//!
//! # Errores
//!
//! | Variante         | Causa                                              |
//! |------------------|-----------------------------------------------------|
//! | `NameTooLong`    | Nombre >= IFNAMSIZ (bug interno — nunca de usuario) |
//! | `CommandFailed`  | `ip` retornó status != 0 (permisos, interfaz existe)|
//! | `SpawnFailed`    | No se pudo ejecutar el binario `ip`                 |

use std::process::Stdio;

use tracing::{debug, warn};

/// Límite POSIX para nombres de interfaces de red (IFNAMSIZ - 1).
const IFNAMSIZ_MAX: usize = 15;

/// Error de gestión de interfaces TAP.
#[derive(Debug, thiserror::Error)]
pub enum TapError {
    #[error("nombre de interfaz TAP demasiado largo: '{0}' ({1} chars, max {IFNAMSIZ_MAX})")]
    NameTooLong(String, usize),

    #[error("comando 'ip {args}' falló (status {status}): {stderr}")]
    CommandFailed {
        args: String,
        status: i32,
        stderr: String,
    },

    #[error("no se pudo ejecutar 'ip': {0}")]
    SpawnFailed(#[from] std::io::Error),
}

impl From<TapError> for cordero_hypervisor::HypervisorError {
    fn from(e: TapError) -> Self {
        cordero_hypervisor::HypervisorError::Backend(format!("TAP: {}", e))
    }
}

/// Genera el nombre de la interfaz TAP para una instancia Firecracker.
///
/// Formato: `fc-<primeros 8 chars hexadecimales del UUID sin guiones>`.
/// Longitud resultante: 11 chars (< 15, respeta IFNAMSIZ).
pub fn tap_name_for_id(id: uuid::Uuid) -> String {
    // Tomar los primeros 8 chars del UUID simple (sin guiones)
    let hex = id.simple().to_string();
    format!("fc-{}", &hex[..8])
}

/// Valida que un nombre de interfaz cumple con IFNAMSIZ.
///
/// # Errores
/// `TapError::NameTooLong` si el nombre tiene más de 15 caracteres.
fn validate_ifname(name: &str) -> Result<(), TapError> {
    if name.len() > IFNAMSIZ_MAX {
        return Err(TapError::NameTooLong(name.to_string(), name.len()));
    }
    Ok(())
}

/// Ejecuta un comando `ip` con los args dados — NUNCA via shell.
///
/// # Seguridad
/// Los argumentos se pasan como slice a `.args()`, sin interpolación de shell.
/// El PATH del sistema se usa para localizar `ip`; en entornos de producción
/// se recomienda usar la ruta absoluta `/sbin/ip`.
async fn run_ip(args: &[&str]) -> Result<(), TapError> {
    let args_str = args.join(" ");
    debug!(cmd = "ip", args = %args_str, "ejecutando comando ip");

    let output = tokio::process::Command::new("ip")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(TapError::SpawnFailed)?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        let status = output.status.code().unwrap_or(-1);
        warn!(
            cmd = "ip",
            args = %args_str,
            status,
            stderr = %stderr,
            "comando ip falló"
        );
        return Err(TapError::CommandFailed {
            args: args_str,
            status,
            stderr,
        });
    }

    debug!(cmd = "ip", args = %args_str, "comando ip OK");
    Ok(())
}

/// Crea una interfaz TAP y la conecta al bridge especificado.
///
/// Pasos ejecutados:
/// 1. `ip tuntap add <name> mode tap` — crea la interfaz TAP
/// 2. `ip link set <name> master <bridge>` — conecta al bridge
/// 3. `ip link set <name> up` — activa la interfaz
///
/// # Fail-safe
/// Si cualquier paso falla después de crear la interfaz, se intenta
/// destruirla para no dejar recursos huérfanos.
///
/// # Errores
/// - `TapError::NameTooLong` si el nombre supera IFNAMSIZ.
/// - `TapError::CommandFailed` si `ip` falla (típicamente por falta de permisos).
pub async fn create_tap(name: &str, bridge: &str) -> Result<(), TapError> {
    validate_ifname(name)?;

    // Paso 1: crear la interfaz TAP
    if let Err(e) = run_ip(&["tuntap", "add", name, "mode", "tap"]).await {
        return Err(e);
    }

    // Paso 2: conectar al bridge — si falla, destruir la TAP creada
    if let Err(e) = run_ip(&["link", "set", name, "master", bridge]).await {
        warn!(name, bridge, error = %e, "fallo conectando TAP al bridge, destruyendo TAP");
        let _ = destroy_tap(name).await;
        return Err(e);
    }

    // Paso 3: activar la interfaz — si falla, destruir
    if let Err(e) = run_ip(&["link", "set", name, "up"]).await {
        warn!(name, error = %e, "fallo activando TAP, destruyendo");
        let _ = destroy_tap(name).await;
        return Err(e);
    }

    debug!(name, bridge, "interfaz TAP creada y activada");
    Ok(())
}

/// Destruye una interfaz TAP.
///
/// Pasos ejecutados:
/// 1. `ip link set <name> down` — desactiva la interfaz
/// 2. `ip tuntap del <name> mode tap` — elimina la interfaz
///
/// Los errores del paso 1 se loguean como warnings pero no abortan:
/// el paso 2 (eliminación real) se intenta siempre.
pub async fn destroy_tap(name: &str) -> Result<(), TapError> {
    validate_ifname(name)?;

    // Intentar bajar la interfaz — si falla (ya estaba down), continuar
    if let Err(e) = run_ip(&["link", "set", name, "down"]).await {
        warn!(name, error = %e, "fallo bajando interfaz TAP (puede que ya estuviera down)");
    }

    // Eliminar — este paso sí propaga el error
    run_ip(&["tuntap", "del", name, "mode", "tap"]).await?;

    debug!(name, "interfaz TAP destruida");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verifica que los nombres TAP generados respetan IFNAMSIZ (<= 15 chars).
    #[test]
    fn tap_name_format_respects_ifnamsiz() {
        // Generar 100 UUIDs y verificar que todos producen nombres válidos
        for _ in 0..100 {
            let id = uuid::Uuid::new_v4();
            let name = tap_name_for_id(id);

            assert!(
                name.len() <= IFNAMSIZ_MAX,
                "nombre TAP '{}' tiene {} chars, excede IFNAMSIZ ({})",
                name,
                name.len(),
                IFNAMSIZ_MAX
            );

            assert!(
                name.starts_with("fc-"),
                "nombre TAP '{}' debe empezar con 'fc-'",
                name
            );

            // 8 chars hex después del prefijo
            let suffix = &name[3..];
            assert_eq!(
                suffix.len(),
                8,
                "sufijo del nombre TAP '{}' debe tener 8 chars",
                name
            );

            assert!(
                suffix.chars().all(|c| c.is_ascii_hexdigit()),
                "sufijo del nombre TAP '{}' debe ser hex ASCII",
                name
            );
        }
    }

    /// Verifica que la validación de nombres rechaza strings demasiado largos.
    #[test]
    fn tap_name_validation_rejects_long_names() {
        // 16 chars = exactamente IFNAMSIZ — debe fallar
        let long_name = "a".repeat(16);
        assert!(
            validate_ifname(&long_name).is_err(),
            "nombre de 16 chars debe ser rechazado"
        );

        // 15 chars = máximo válido
        let max_name = "a".repeat(15);
        assert!(
            validate_ifname(&max_name).is_ok(),
            "nombre de 15 chars debe ser aceptado"
        );
    }

    /// Verifica que nombres generados internamente nunca son demasiado largos.
    #[test]
    fn tap_name_for_id_never_exceeds_limit() {
        let id = uuid::Uuid::new_v4();
        let name = tap_name_for_id(id);
        assert!(validate_ifname(&name).is_ok());
        // La longitud exacta esperada es 11: "fc-" (3) + 8 chars hex
        assert_eq!(name.len(), 11);
    }
}
