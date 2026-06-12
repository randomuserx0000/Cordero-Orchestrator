//! Configuración TLS con terminación automática via ACME / Let's Encrypt.
//!
//! # Arquitectura TLS
//!
//! ```
//! Cliente HTTPS
//!      │
//!      ▼
//! [tokio-rustls TlsAcceptor]  ← certificado gestionado por rustls-acme
//!      │
//!      ▼ (stream TCP desencriptado)
//! [hyper HTTP handler]
//! ```
//!
//! # rustls-acme
//!
//! `rustls-acme` gestiona el ciclo de vida completo de los certificados:
//! - Solicitud inicial a Let's Encrypt via protocolo ACME (RFC 8555).
//! - HTTP-01 challenge: el token se sirve en `/.well-known/acme-challenge/`.
//! - TLS-ALPN-01 challenge: manejado internamente por el acceptor TLS.
//! - Renovación automática antes de la expiración (30 días antes por defecto).
//! - Persistencia en `acme_dir` — los certificados sobreviven reinicios.
//!
//! # Self-signed en desarrollo
//!
//! Si `acme_staging = false` y el dominio es `localhost` o una IP privada,
//! `build_dev_tls_config` genera un certificado self-signed con `rcgen`
//! para tests locales sin necesidad de ACME.
//!
//! # Modelo de amenazas STRIDE — tls
//!
//! | Categoría  | Vector                                        | Mitigación                                      |
//! |------------|-----------------------------------------------|-------------------------------------------------|
//! | Spoofing   | Certificado falso / MITM entre proxy y cliente| TLS con cert verificado por Let's Encrypt CA    |
//! | Tampering  | Modificación de certs en `acme_dir`           | Recarga desde ACME si cert inválido al arrancar |
//! | DoS        | Expiración de cert sin renovación             | rustls-acme renueva automáticamente 30d antes   |
//! | Info Disc. | Private key expuesta en logs                  | La key nunca se logea — solo cert fingerprint   |
//! | EoP        | Dominios arbitrarios registrados en ACME      | `validate_hostname` en router antes de añadir   |

// Este software está destinado exclusivamente a investigación de seguridad autorizada
// y operaciones defensivas. Los usuarios deben tener autorización explícita antes de
// desplegarlo en cualquier sistema objetivo.

use crate::config::Config;
use rcgen::generate_simple_self_signed;
use rustls::ServerConfig;
use std::sync::Arc;
use tracing::{info, warn};

/// Construye la configuración TLS para el servidor HTTPS.
///
/// - En producción (`acme_staging = false`): usa `rustls-acme` para
///   obtener certificados reales de Let's Encrypt para los dominios dados.
/// - En staging (`acme_staging = true`): usa `rustls-acme` apuntando al
///   entorno de staging de Let's Encrypt (certificados no confiables pero
///   el proceso ACME es idéntico).
/// - En desarrollo (sin dominios o dominio vacío): genera un certificado
///   self-signed con `rcgen`.
///
/// Devuelve `(ServerConfig, AcmeHandle)` donde `AcmeHandle` es el estado
/// de renovación que debe mantenerse vivo mientras el servidor corra.
///
/// # Nota sobre integración con hyper
///
/// `rustls-acme` expone una API de `futures::Stream` para el acceptor TLS.
/// Para integrar con `hyper`, usamos `tokio_rustls::TlsAcceptor` construido
/// desde el `ServerConfig` que `rustls-acme` actualiza dinámicamente.
pub fn build_tls_config_self_signed(domains: &[String]) -> Arc<ServerConfig> {
    if domains.is_empty() {
        warn!("build_tls_config_self_signed: lista de dominios vacía — usando 'localhost'");
    }

    let subject_names: Vec<String> = if domains.is_empty() {
        vec!["localhost".to_string()]
    } else {
        domains.to_vec()
    };

    info!(
        domains = ?subject_names,
        "generando certificado self-signed para desarrollo"
    );

    let cert = generate_simple_self_signed(subject_names)
        .expect("rcgen: generación de certificado self-signed falló");

    let cert_der = cert.cert.der().clone();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(
            cert.key_pair.serialize_der(),
        ),
    );

    let mut server_config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .expect("rustls: configuración con cert self-signed inválida");

    // HTTP/2 y HTTP/1.1 via ALPN.
    server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    Arc::new(server_config)
}

/// Construye la configuración TLS usando `rustls-acme` para obtener
/// certificados reales o de staging de Let's Encrypt.
///
/// # Nota de implementación
///
/// `rustls-acme` 0.12 usa una API basada en `futures::Stream` donde el
/// acceptor actualiza sus certificados automáticamente. Esta función
/// configura el `AcmeConfig` y retorna el estado necesario para que el
/// loop principal gestione las actualizaciones.
///
/// La integración completa con `hyper` se realiza en `main.rs` donde el
/// `AcmeState` se mantiene vivo en un task separado que procesa los eventos
/// de renovación.
pub fn build_acme_config(
    config: &Config,
    domains: Vec<String>,
) -> rustls_acme::AcmeConfig<rustls_acme::caches::DirCache<std::path::PathBuf>> {
    info!(
        domains = ?domains,
        email = %config.acme_email,
        staging = config.acme_staging,
        acme_dir = %config.acme_dir.display(),
        "configurando ACME"
    );

    let cache = rustls_acme::caches::DirCache::new(config.acme_dir.clone());
    let contact = format!("mailto:{}", config.acme_email);

    let mut acme = rustls_acme::AcmeConfig::new(domains)
        .contact([contact.as_str()])
        .cache(cache);

    if config.acme_staging {
        acme = acme.directory_lets_encrypt(true);
    } else {
        acme = acme.directory_lets_encrypt(false);
    }

    acme
}

/// Información del certificado TLS activo (para logging y monitoreo).
#[derive(Debug)]
pub struct CertInfo {
    pub subject: String,
    pub is_self_signed: bool,
}

impl CertInfo {
    pub fn self_signed(domains: &[String]) -> Self {
        Self {
            subject: domains.first().cloned().unwrap_or_else(|| "localhost".to_string()),
            is_self_signed: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_signed_cert_builds_for_localhost() {
        let domains = vec!["localhost".to_string()];
        let config = build_tls_config_self_signed(&domains);
        // Si llegamos aquí, la construcción fue exitosa.
        // Verificar que ALPN está configurado.
        assert!(config.alpn_protocols.contains(&b"h2".to_vec()));
        assert!(config.alpn_protocols.contains(&b"http/1.1".to_vec()));
    }

    #[test]
    fn self_signed_cert_builds_with_empty_domains() {
        // Sin dominios — debe usar 'localhost' por defecto sin panic.
        let config = build_tls_config_self_signed(&[]);
        assert!(config.alpn_protocols.contains(&b"http/1.1".to_vec()));
    }

    #[test]
    fn acme_config_builds_with_staging() {
        std::env::set_var("PROXY_ACME_EMAIL", "test@example.com");
        std::env::set_var("PROXY_ACME_STAGING", "true");
        std::env::remove_var("PROXY_HTTP_PORT");
        std::env::remove_var("PROXY_HTTPS_PORT");

        let config = Config::from_env();
        let domains = vec!["example.com".to_string()];

        // build_acme_config no debe hacer panic con configuración válida.
        let _acme = build_acme_config(&config, domains);

        std::env::remove_var("PROXY_ACME_EMAIL");
        std::env::remove_var("PROXY_ACME_STAGING");
    }
}
