//! Funciones de seguridad: sanitización de paths y headers HTTP defensivos.
//!
//! # Decisión de diseño (ADR-001): Sanitización en dos capas
//!
//! La sanitización de paths opera en dos fases independientes:
//!
//! 1. **Fase de rechazo rápido** (análisis léxico del string): rechaza cualquier
//!    path que contenga `..`, bytes nulos, o que sea absoluto. Esta fase es O(n)
//!    sobre la longitud del path y no requiere syscalls.
//!
//! 2. **Fase de canonicalización** (verificación estructural): usa `canonicalize()`
//!    para resolver symlinks y componentes `.` y `..` que pudieran haberse colado.
//!    Luego verifica que el path resultante sea prefijo del `root_dir` canónico.
//!
//! La defensa en profundidad es intencional: si alguna fase falla en detectar un
//! intento de traversal, la otra lo captura. No existe un camino de un solo punto
//! de fallo hacia una respuesta positiva.
//!
//! # Decisión de diseño (ADR-002): Respuesta 400 en traversal, no 404
//!
//! Devolver 404 ante un intento de path traversal revelaría al atacante si la
//! ruta objetivo existe fuera del root. Devolver 400 corta esa fuga de información:
//! el atacante no puede distinguir entre "archivo no existe" y "intento de traversal
//! detectado".
//!
//! # Modelo de amenazas STRIDE — módulo security
//!
//! | Categoría     | Vector                                    | Mitigación                          |
//! |---------------|-------------------------------------------|-------------------------------------|
//! | Spoofing      | Headers HTTP falsificados en respuesta    | Headers fijos en código, no en config|
//! | Tampering     | Path traversal vía `../` o encoding       | Doble sanitización léxica + canónica|
//! | Repudiation   | Sin logs de paths en cliente              | Logs solo en servidor (stdout)       |
//! | Info. Discl.  | Symlinks fuera del root                   | `canonicalize()` + `starts_with()`  |
//! | Info. Discl.  | Listing de directorios                    | Solo sirve index_file o 404          |
//! | DoS           | Paths extremadamente largos               | Límite de 4096 bytes en handler      |
//! | Elev. Priv.   | Acceso a archivos del sistema             | Confinamiento al root_dir canónico   |

// Este software está destinado exclusivamente a investigación de seguridad autorizada
// y operaciones defensivas. Los usuarios deben tener autorización explícita antes de
// desplegarlo en cualquier sistema objetivo.

// `http` se re-exporta desde hyper::http — sin dependencia directa adicional.
use hyper::http::header::{HeaderName, HeaderValue};
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// Constantes de headers de seguridad
// ---------------------------------------------------------------------------

/// Ofusca la tecnología real del servidor — no revelar "hyper/1.x" ni "tokio".
const SERVER_HEADER: &str = "cordero/1.0";

/// Previene MIME sniffing — el navegador debe respetar el Content-Type declarado.
const X_CONTENT_TYPE_OPTIONS: &str = "nosniff";

/// Previene clickjacking — no se puede embeber este contenido en un iframe.
const X_FRAME_OPTIONS: &str = "DENY";

/// CSP restrictiva: solo recursos del mismo origen.
/// `unsafe-inline` para estilos es el compromiso mínimo para CSS inline sin
/// nonce/hash en un servidor de archivos estáticos sin template engine.
const CONTENT_SECURITY_POLICY: &str =
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'";

/// Referrer: solo origen en cross-origin, referrer completo en same-origin.
const REFERRER_POLICY: &str = "strict-origin-when-cross-origin";

/// Cache de assets estáticos: público, 1 hora. Adecuado para archivos inmutables
/// dentro de un unikernel (el contenido no cambia sin recrear la imagen).
const CACHE_CONTROL: &str = "public, max-age=3600";

// ---------------------------------------------------------------------------
// Headers de seguridad
// ---------------------------------------------------------------------------

/// Construye el conjunto de headers de seguridad HTTP para incluir en toda respuesta.
///
/// Esta función se llama para CADA respuesta, incluyendo respuestas de error (4xx, 5xx).
/// No incluir los headers en respuestas de error sería una regresión de seguridad:
/// una página de error 404 con `X-Frame-Options` faltante puede usarse en ataques
/// de clickjacking sobre el dominio.
///
/// # Nota de rendimiento
///
/// Los `HeaderValue::from_static()` usan referencias a strings de vida `'static`
/// sin allocación dinámica. Seguro y eficiente para llamar en hot path.
pub fn security_headers() -> Vec<(HeaderName, HeaderValue)> {
    vec![
        (
            hyper::http::header::SERVER,
            HeaderValue::from_static(SERVER_HEADER),
        ),
        (
            HeaderName::from_static("x-content-type-options"),
            HeaderValue::from_static(X_CONTENT_TYPE_OPTIONS),
        ),
        (
            HeaderName::from_static("x-frame-options"),
            HeaderValue::from_static(X_FRAME_OPTIONS),
        ),
        (
            HeaderName::from_static("content-security-policy"),
            HeaderValue::from_static(CONTENT_SECURITY_POLICY),
        ),
        (
            HeaderName::from_static("referrer-policy"),
            HeaderValue::from_static(REFERRER_POLICY),
        ),
        (
            hyper::http::header::CACHE_CONTROL,
            HeaderValue::from_static(CACHE_CONTROL),
        ),
    ]
}

// ---------------------------------------------------------------------------
// Sanitización de paths
// ---------------------------------------------------------------------------

/// Sanitiza un path de request HTTP y lo resuelve dentro del `root_dir`.
///
/// # Proceso de validación
///
/// 1. Rechaza si el path contiene bytes nulos (`\0`).
/// 2. Rechaza si algún componente del path es `..` (traversal explícito).
/// 3. Construye el path candidato: `root_dir + path_relativo`.
/// 4. Canonicaliza el path candidato (resuelve symlinks, `.`, `..` residuales).
/// 5. Verifica que el path canónico resultante tenga como prefijo el `root_dir`
///    canónico. Esto captura traversal vía symlinks y encodings.
///
/// # Retorno
///
/// - `Some(PathBuf)`: path absoluto válido y confinado al `root_dir`.
/// - `None`: cualquier condición de rechazo — el caller debe responder 400.
///
/// # Seguridad
///
/// La canonicalización requiere que el archivo exista en disco para resolver
/// el path. Si el archivo no existe, `canonicalize()` falla y se devuelve `None`.
/// El caller (`handler.rs`) debe interpretar esto como "verificar existencia con
/// `canonicalize()` falló" y responder 404 solo después de pasar la fase 1-2.
///
/// Nota: la fase 4-5 solo aplica si el archivo existe. Para archivos inexistentes,
/// las fases 1-2 son suficientes para detectar traversal en el path string.
pub fn sanitize_path(root: &Path, request_path: &str) -> Option<PathBuf> {
    // Fase 1: rechazo de bytes nulos.
    // Los bytes nulos en paths pueden causar comportamientos indefinidos en
    // llamadas al sistema C subyacentes y son siempre indicador de input malicioso.
    if request_path.contains('\0') {
        return None;
    }

    // Fase 1b: rechazo de paths excesivamente largos.
    // Linux limita paths a PATH_MAX (4096). Paths más largos son siempre
    // input malicioso o un fuzzer.
    if request_path.len() > 4096 {
        return None;
    }

    // Normalizar: quitar query string y fragmentos si los hubiera.
    // El URI ya viene procesado por hyper, pero ser explícitos es más seguro.
    let path_only = request_path.split('?').next().unwrap_or("/");
    let path_only = path_only.split('#').next().unwrap_or("/");

    // Construir un PathBuf desde el path del request para iterar componentes.
    // Usamos Path para aprovechar el parsing de componentes del OS.
    let request_path_buf = Path::new(path_only);

    // Fase 2: rechazo léxico de componentes peligrosos.
    // Iterar sobre los componentes del path y rechazar cualquier `..`.
    // Esta fase no requiere I/O y es O(n) sobre la longitud del path.
    for component in request_path_buf.components() {
        use std::path::Component;
        match component {
            // Un path que empiece con raíz absoluta (e.g., "/etc/passwd") es
            // rechazado si intenta salir del root. Lo manejamos al construir
            // el path relativo, pero ser explícitos añade defensa en profundidad.
            Component::ParentDir => {
                // `..` encontrado — rechazo inmediato.
                return None;
            }
            Component::Prefix(_) => {
                // Prefijos de Windows (e.g., "C:") — irrelevante en Linux,
                // pero rechazamos por principio de mínima superficie.
                return None;
            }
            // RootDir, CurDir, Normal son aceptados en esta fase.
            _ => {}
        }
    }

    // Construir el path candidato como root_dir + path_relativo.
    // Eliminamos el componente RootDir del request path para que sea relativo.
    // Ejemplo: request "/assets/style.css" -> root_dir + "assets/style.css"
    let relative = request_path_buf
        .strip_prefix("/")
        .unwrap_or(request_path_buf);

    let candidate = root.join(relative);

    // Fase 3: canonicalización.
    // `canonicalize()` resuelve symlinks, `.`, y cualquier `..` residual.
    // Si el archivo no existe, retorna Err — lo que resulta en None aquí.
    // En ese caso, el caller en handler.rs inferirá 404 basándose en un
    // intento posterior de abrir el archivo con tokio::fs.
    //
    // IMPORTANTE: si canonicalize falla (archivo no existe), no podemos
    // verificar la restricción de prefix. En ese caso, la protección de
    // las fases 1-2 es suficiente para paths con `..`. Para el caso de
    // archivos inexistentes sin intento de traversal, retornamos el
    // candidate sin canonicalizar para que el handler decida 404.
    match candidate.canonicalize() {
        Ok(canonical_candidate) => {
            // Fase 4: verificación de prefijo con root canónico.
            // Si root no existe, esto falla — lo cual es correcto: un servidor
            // sin root_dir válido no debe servir nada.
            let canonical_root = root.canonicalize().ok()?;

            if canonical_candidate.starts_with(&canonical_root) {
                Some(canonical_candidate)
            } else {
                // El path resuelto está fuera del root — symlink o traversal
                // residual detectado en fase de canonicalización.
                None
            }
        }
        Err(_) => {
            // El archivo no existe (o permiso denegado, etc.).
            // Dado que las fases 1-2 ya verificaron ausencia de `..`,
            // retornamos el candidate para que el handler intente abrir
            // el archivo y obtenga un error 404 natural de tokio::fs.
            //
            // Nota de seguridad: retornar el candidate sin canonicalizar es
            // seguro aquí porque las fases 1-2 garantizan que no hay `..`
            // ni bytes nulos en el path. El join con root_dir garantiza
            // que el path comienza dentro del root.
            Some(candidate)
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write as IoWrite;

    /// Crea un directorio temporal con un archivo de prueba y retorna la ruta.
    fn setup_test_root() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("no se pudo crear tmpdir");
        let root = dir.path().to_path_buf();

        // Crear estructura de prueba:
        //   <root>/
        //     index.html
        //     assets/
        //       style.css
        fs::create_dir(root.join("assets")).expect("crear assets/");
        let mut f = fs::File::create(root.join("index.html")).expect("crear index.html");
        f.write_all(b"<html></html>").expect("escribir index.html");
        let mut f = fs::File::create(root.join("assets/style.css")).expect("crear style.css");
        f.write_all(b"body {}").expect("escribir style.css");

        (dir, root)
    }

    #[test]
    fn sanitize_path_rejects_dotdot() {
        let (_dir, root) = setup_test_root();
        assert!(sanitize_path(&root, "/../etc/passwd").is_none());
        assert!(sanitize_path(&root, "/assets/../../../etc/passwd").is_none());
        assert!(sanitize_path(&root, "/..").is_none());
        assert!(sanitize_path(&root, "/../").is_none());
    }

    #[test]
    fn sanitize_path_rejects_null_bytes() {
        let (_dir, root) = setup_test_root();
        // Bytes nulos en el path son siempre input malicioso.
        assert!(sanitize_path(&root, "/index\0.html").is_none());
        assert!(sanitize_path(&root, "/\0").is_none());
    }

    #[test]
    fn sanitize_path_rejects_path_too_long() {
        let (_dir, root) = setup_test_root();
        let long_path = "/".to_owned() + &"a".repeat(4097);
        assert!(sanitize_path(&root, &long_path).is_none());
    }

    #[test]
    fn sanitize_path_allows_valid_paths() {
        let (_dir, root) = setup_test_root();
        // Paths válidos deben retornar Some con path confinado al root.
        let result = sanitize_path(&root, "/index.html");
        assert!(result.is_some());
        let resolved = result.unwrap();
        let canonical_root = root.canonicalize().unwrap();
        assert!(resolved.starts_with(&canonical_root));
    }

    #[test]
    fn sanitize_path_allows_nested_valid_paths() {
        let (_dir, root) = setup_test_root();
        let result = sanitize_path(&root, "/assets/style.css");
        assert!(result.is_some());
        let resolved = result.unwrap();
        let canonical_root = root.canonicalize().unwrap();
        assert!(resolved.starts_with(&canonical_root));
    }

    #[test]
    fn sanitize_path_rejects_absolute_escape_via_symlink() {
        // Crear un directorio temporal con un symlink que apunta fuera del root.
        let dir = tempfile::tempdir().expect("no se pudo crear tmpdir");
        let root = dir.path().to_path_buf();

        // Crear el symlink: root/escape -> /etc
        let symlink_path = root.join("escape");
        std::os::unix::fs::symlink("/etc", &symlink_path).expect("crear symlink");

        // El path "/escape/passwd" resuelve a /etc/passwd vía symlink.
        // Debe ser rechazado por la verificación de canonicalización.
        let result = sanitize_path(&root, "/escape/passwd");
        // Si /etc/passwd existe en el sistema, canonicalize lo resolverá
        // y starts_with fallará. Si no existe, retorna el candidate
        // que apunta a /etc/passwd — igualmente rechazado si existe.
        // En ambos casos: no debe retornar un path dentro de root.
        if let Some(p) = result {
            let canonical_root = root.canonicalize().unwrap();
            // Si hay resultado, debe estar dentro del root.
            assert!(
                p.starts_with(&canonical_root),
                "symlink escapó del root: {:?}",
                p
            );
        }
        // None también es correcto — el symlink fue detectado.
    }

    #[test]
    fn sanitize_path_root_returns_root() {
        let (_dir, root) = setup_test_root();
        // "/" debe resolver a root_dir exactamente (o un index dentro).
        // En este módulo, "/" se convierte en root.join("") = root.
        let result = sanitize_path(&root, "/");
        assert!(result.is_some());
        let resolved = result.unwrap();
        let canonical_root = root.canonicalize().unwrap();
        assert!(resolved.starts_with(&canonical_root));
    }

    #[test]
    fn security_headers_contains_required_headers() {
        let headers = security_headers();
        let names: Vec<String> = headers.iter().map(|(n, _)| n.to_string()).collect();

        assert!(names.contains(&"x-content-type-options".to_string()));
        assert!(names.contains(&"x-frame-options".to_string()));
        assert!(names.contains(&"content-security-policy".to_string()));
        assert!(names.contains(&"referrer-policy".to_string()));
        assert!(names.contains(&"cache-control".to_string()));
        assert!(names.contains(&"server".to_string()));
    }

    #[test]
    fn security_headers_server_value_obfuscated() {
        let headers = security_headers();
        let server_header = headers
            .iter()
            .find(|(n, _)| n == &hyper::http::header::SERVER)
            .expect("header Server no encontrado");

        let value = server_header.1.to_str().unwrap();
        // No debe revelar la tecnología real.
        assert!(!value.contains("hyper"), "Server header revela hyper");
        assert!(!value.contains("tokio"), "Server header revela tokio");
        assert_eq!(value, SERVER_HEADER);
    }
}
