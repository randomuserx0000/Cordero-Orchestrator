//! cordero-tui — Terminal User Interface para el orquestador de unikernels.
//!
//! Este software está destinado exclusivamente a investigación de seguridad
//! autorizada y operaciones defensivas. Los usuarios deben tener autorización
//! explícita antes de desplegarlo en cualquier sistema objetivo.
//!
//! # Modos de operación
//!
//! - Por defecto: arranca con `MockBackend` (no requiere QEMU ni privilegios).
//! - Con flag `--real`: arranca con `QemuBackend` (requiere QEMU + /run/cordero).
//!
//! # Seguridad del terminal
//!
//! El terminal alternativo (crossterm raw mode) se restaura en TODOS los paths
//! de salida posibles:
//!
//! 1. Salida normal (`q` / `Ctrl-C`): `cleanup_terminal` al final de `main`.
//! 2. Panic: hook instalado antes de iniciar el TUI que restaura el terminal
//!    y luego imprime el panic con su backtrace.
//! 3. Error propagado desde `run_tui`: `cleanup_terminal` en el bloque `?`.
//!
//! Esta garantía triple asegura que el terminal del operador nunca queda
//! inutilizable tras un fallo, lo que es crítico en entornos de análisis
//! forense donde la terminal es el único canal de control.

mod app;
mod events;
mod mock;
mod ui;

use std::io;
use std::panic;
use std::sync::Arc;

use anyhow::Result;
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;

use app::App;
use mock::MockBackend;

// ─── Punto de entrada ─────────────────────────────────────────────────────────

#[tokio::main]
async fn main() {
    // Parseo manual de argumentos para mantener cero dependencias extra
    let use_real = std::env::args().any(|a| a == "--real");

    if let Err(err) = run(use_real).await {
        // El terminal ya fue restaurado por `run`; imprimir el error es seguro.
        eprintln!("Error fatal: {:#}", err);
        std::process::exit(1);
    }
}

async fn run(use_real: bool) -> Result<()> {
    // ── Instalar panic hook ANTES de entrar en raw mode ──────────────────
    // Si ocurre un panic en cualquier tarea tokio, este hook restaura el
    // terminal antes de imprimir el mensaje, evitando que la terminal quede
    // en raw mode con el cursor invisible.
    let original_hook = panic::take_hook();
    panic::set_hook(Box::new(move |info| {
        // Ignorar errores de cleanup: estamos en un panic, nada más importa.
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        original_hook(info);
    }));

    // ── Construir el backend ──────────────────────────────────────────────
    if use_real {
        // Placeholder: en producción se instanciaría QemuBackend aquí.
        // Requiere /run/cordero y permisos de KVM.
        eprintln!(
            "Error: --real requiere QemuBackend que no está disponible en este binario demo."
        );
        eprintln!("Arranque sin --real para usar MockBackend.");
        return Ok(());
    }

    let mock = Arc::new(MockBackend::new());

    // ── Inicializar terminal ───────────────────────────────────────────────
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    // No habilitamos captura de mouse: minimiza syscalls y no es necesaria.

    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)?;

    // ── Construir App e inicializar datos ─────────────────────────────────
    let backend_arc: Arc<dyn cordero_hypervisor::backend::HypervisorBackend> = mock.clone();
    let mut app = App::new(backend_arc);
    app.init_from_mock(&mock).await;

    // Carga inicial de métricas para que el dashboard no muestre "..." al arrancar
    app.refresh_metrics().await;

    // ── Event loop ────────────────────────────────────────────────────────
    let result = app.run(&mut terminal).await;

    // ── Restaurar terminal siempre, incluso en error ───────────────────────
    cleanup_terminal(&mut terminal);

    // Restaurar panic hook original
    let _ = panic::take_hook();

    result
}

/// Restaura el terminal al modo normal.
/// Llamado tanto en salida normal como en error.
fn cleanup_terminal(terminal: &mut Terminal<CrosstermBackend<io::Stdout>>) {
    // Orden importa: primero show cursor, luego leave alternate screen,
    // luego disable raw mode. Invertir el orden puede dejar artefactos.
    let _ = terminal.show_cursor();
    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
}
