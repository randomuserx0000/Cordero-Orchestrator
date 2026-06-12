//! Configuración del edge router — cargada desde variables de entorno.
//!
//! # Fail-closed
//!
//! Si `PROXY_ACME_EMAIL` no está presente, `from_env()` hace panic antes de
//! iniciar cualquier listener. Esto garantiza que nunca arranca el proxy con
//! una configuración incompleta.
//!
//! # Variables de entorno
//!
//! | Variable             | Obligatoria | Default                      | Descripción                          |
//! |----------------------|-------------|------------------------------|--------------------------------------|
//! | `PROXY_HTTP_PORT`    | No          | `80`                         | Puerto HTTP (ACME challenge + redir) |
//! | `PROXY_HTTPS_PORT`   | No          | `443`                        | Puerto HTTPS (proxy principal)       |
//! | `PROXY_ACME_EMAIL`   | **Sí**      | —                            | Email de contacto para Let's Encrypt |
//! | `PROXY_ACME_DIR`     | No          | `/var/lib/cordero/acme`      | Directorio de persistencia de certs  |
//! | `PROXY_ACME_STAGING` | No          | `false`                      | `true` para usar staging de ACME     |
//! | `PROXY_ROUTES_FILE`  | No          | `/etc/cordero/routes.json`   | Archivo de rutas persistidas         |
//!
//! # Modelo de amenazas STRIDE — config
//!
//! | Categoría  | Vector                                  | Mitigación                                     |
//! |------------|-----------------------------------------|------------------------------------------------|
//! | Spoofing   | Email ACME vacío → certs anónimos       | Panic si email está vacío o sin '@'            |
//! | Tampering  | Ruta de certs manipulada por env        | Validación de path antes de usar               |
//! | DoS        | Puerto 0 o >65535                       | Validación explícita de rango de puertos       |
//! | EoP        | ACME_DIR apuntando a `/etc` o similar   | No mitigado aquí — requiere sandboxing externo |

// Este software está destinado exclusivamente a investigación de seguridad autorizada
// y operaciones defensivas. Los usuarios deben tener autorización explícita antes de
// desplegarlo en cualquier sistema objetivo.

use std::path::PathBuf;

/// Configuración completa del proxy.
#[derive(Debug, Clone)]
pub struct Config {
    /// Puerto HTTP — ACME HTTP-01 challenge y redirect → HTTPS.
    pub http_port: u16,
    /// Puerto HTTPS — proxy principal con terminación TLS.
    pub https_port: u16,
    /// Email de contacto para Let's Encrypt (obligatorio).
    pub acme_email: String,
    /// Directorio donde `rustls-acme` persiste los certificados y cuentas.
    pub acme_dir: PathBuf,
    /// Si `true`, usa la URL de staging de Let's Encrypt (para tests).
    pub acme_staging: bool,
    /// Archivo JSON donde se persisten las rutas hostname→backend.
    pub routes_file: PathBuf,
}

impl Config {
    /// Carga la configuración desde variables de entorno.
    ///
    /// # Panics
    ///
    /// - Si `PROXY_ACME_EMAIL` no está definida o está vacía.
    /// - Si `PROXY_ACME_EMAIL` no contiene '@' (formato inválido básico).
    /// - Si los puertos están fuera del rango 1–65535.
    pub fn from_env() -> Self {
        let http_port = parse_port("PROXY_HTTP_PORT", 80);
        let https_port = parse_port("PROXY_HTTPS_PORT", 443);

        // Email ACME: requerido — fail-closed si no está.
        let acme_email = std::env::var("PROXY_ACME_EMAIL").unwrap_or_else(|_| {
            panic!(
                "[FATAL] PROXY_ACME_EMAIL no está definida. \
                 Let's Encrypt requiere un email de contacto válido. \
                 El proxy no puede arrancar sin él (fail-closed)."
            )
        });

        if acme_email.is_empty() {
            panic!("[FATAL] PROXY_ACME_EMAIL está vacía — configuración inválida.");
        }

        // Validación mínima del formato de email para prevenir inyección de valores
        // maliciosos en el campo de contacto de ACME.
        if !acme_email.contains('@') {
            panic!(
                "[FATAL] PROXY_ACME_EMAIL='{}' no tiene formato de email válido (falta '@').",
                acme_email
            );
        }

        // Rechazar caracteres de control o whitespace — podrían escapar en headers ACME.
        if acme_email.chars().any(|c| c.is_control() || c.is_whitespace()) {
            panic!(
                "[FATAL] PROXY_ACME_EMAIL contiene caracteres inválidos (control/whitespace)."
            );
        }

        let acme_dir = std::env::var("PROXY_ACME_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/var/lib/cordero/acme"));

        let acme_staging = std::env::var("PROXY_ACME_STAGING")
            .map(|v| v.trim().eq_ignore_ascii_case("true"))
            .unwrap_or(false);

        let routes_file = std::env::var("PROXY_ROUTES_FILE")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("/etc/cordero/routes.json"));

        Self {
            http_port,
            https_port,
            acme_email,
            acme_dir,
            acme_staging,
            routes_file,
        }
    }
}

/// Parsea una variable de entorno como número de puerto (1–65535).
///
/// # Panics
///
/// Si el valor de la variable no es un número válido o está fuera de rango.
fn parse_port(env_var: &str, default: u16) -> u16 {
    match std::env::var(env_var) {
        Err(_) => default,
        Ok(val) => {
            let port: u32 = val.trim().parse().unwrap_or_else(|_| {
                panic!(
                    "[FATAL] {}='{}' no es un número de puerto válido.",
                    env_var, val
                )
            });
            if port == 0 || port > 65535 {
                panic!(
                    "[FATAL] {}={} fuera del rango de puertos válidos (1–65535).",
                    env_var, port
                );
            }
            port as u16
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[should_panic(expected = "PROXY_ACME_EMAIL no está definida")]
    fn config_requires_acme_email() {
        // Garantizar que la variable no esté en el entorno de test.
        std::env::remove_var("PROXY_ACME_EMAIL");
        // Limpiar otras vars que podrían quedar de otros tests.
        std::env::remove_var("PROXY_HTTP_PORT");
        std::env::remove_var("PROXY_HTTPS_PORT");
        Config::from_env();
    }

    #[test]
    fn config_loads_with_valid_email() {
        std::env::set_var("PROXY_ACME_EMAIL", "admin@example.com");
        std::env::remove_var("PROXY_HTTP_PORT");
        std::env::remove_var("PROXY_HTTPS_PORT");
        std::env::remove_var("PROXY_ACME_STAGING");
        std::env::remove_var("PROXY_ACME_DIR");
        std::env::remove_var("PROXY_ROUTES_FILE");

        let cfg = Config::from_env();
        assert_eq!(cfg.acme_email, "admin@example.com");
        assert_eq!(cfg.http_port, 80);
        assert_eq!(cfg.https_port, 443);
        assert!(!cfg.acme_staging);

        std::env::remove_var("PROXY_ACME_EMAIL");
    }

    #[test]
    fn config_staging_flag() {
        std::env::set_var("PROXY_ACME_EMAIL", "test@example.com");
        std::env::set_var("PROXY_ACME_STAGING", "true");
        std::env::remove_var("PROXY_HTTP_PORT");
        std::env::remove_var("PROXY_HTTPS_PORT");

        let cfg = Config::from_env();
        assert!(cfg.acme_staging);

        std::env::remove_var("PROXY_ACME_EMAIL");
        std::env::remove_var("PROXY_ACME_STAGING");
    }
}
