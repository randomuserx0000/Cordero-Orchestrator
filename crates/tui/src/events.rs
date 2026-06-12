//! Manejo de eventos de entrada de teclado y ticks de refresco.
//!
//! Este software está destinado exclusivamente a investigación de seguridad
//! autorizada y operaciones defensivas. Los usuarios deben tener autorización
//! explícita antes de desplegarlo en cualquier sistema objetivo.
//!
//! # Modelo de eventos
//!
//! Dos tareas tokio producen eventos hacia el main loop:
//!
//! - `input_task`: usa `spawn_blocking` para leer eventos crossterm de forma
//!   síncrona (crossterm::event::read es blocking) sin bloquear el runtime.
//! - `tick_task`: emite `Event::Tick` cada `TICK_INTERVAL` para refrescar métricas.
//!
//! El canal es `mpsc::unbounded_channel` para evitar bloqueos en la tarea
//! de input cuando el main loop está ocupado redibujando.
//!
//! # Sin dependencias extra
//!
//! No se usa `EventStream` de crossterm (que requiere el crate `futures`).
//! La lectura bloqueante se delega a `tokio::task::spawn_blocking`, que es
//! la solución idiomática de tokio para I/O bloqueante sin dependencias extra.

use crossterm::event::{self, Event as CrosstermEvent, KeyCode, KeyEvent, KeyModifiers};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time;

/// Intervalo de refresco de métricas.
pub const TICK_INTERVAL: Duration = Duration::from_secs(2);

/// Timeout de polling para eventos de teclado.
/// Un valor bajo mantiene el TUI responsivo sin consumir CPU extra.
const POLL_TIMEOUT: Duration = Duration::from_millis(100);

/// Eventos que el main loop puede recibir.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub enum Event {
    /// Tecla pulsada por el usuario.
    Key(KeyEvent),
    /// Tick periódico para refrescar métricas (cada `TICK_INTERVAL`).
    Tick,
    /// La terminal cambió de tamaño.
    Resize(u16, u16),
}

/// Lanza las tareas de input y tick, devuelve el receptor del canal.
///
/// # Cancel safety
/// Ambas tareas finalizan cuando el receptor del canal se cierra (drop).
pub fn spawn_event_tasks() -> mpsc::UnboundedReceiver<Event> {
    let (tx, rx) = mpsc::unbounded_channel::<Event>();

    // ── Tarea de input: crossterm (bloqueante) vía spawn_blocking ──────────
    // crossterm::event::read() bloquea el thread hasta que hay un evento.
    // Usamos poll() con timeout para poder comprobar si el canal sigue abierto.
    {
        let tx = tx.clone();
        tokio::spawn(async move {
            loop {
                // spawn_blocking devuelve Result<T, JoinError>; el closure
                // interno devuelve Option<Event> (None = canal cerrado).
                let result = tokio::task::spawn_blocking(move || {
                    // poll() con timeout: no bloquea para siempre
                    if event::poll(POLL_TIMEOUT).unwrap_or(false) {
                        match event::read() {
                            Ok(CrosstermEvent::Key(key)) => Some(Event::Key(key)),
                            Ok(CrosstermEvent::Resize(w, h)) => Some(Event::Resize(w, h)),
                            _ => None,
                        }
                    } else {
                        None // timeout sin evento
                    }
                })
                .await;

                match result {
                    Ok(Some(ev)) => {
                        if tx.send(ev).is_err() {
                            break; // receptor cerrado: salir limpiamente
                        }
                    }
                    Ok(None) => {
                        // poll() expiró sin evento; continuar el loop
                        // Verificar que el receptor sigue activo
                        if tx.is_closed() {
                            break;
                        }
                    }
                    Err(_) => break, // JoinError en spawn_blocking
                }
            }
        });
    }

    // ── Tarea de tick: intervalo fijo ──────────────────────────────────────
    {
        let tx = tx.clone();
        tokio::spawn(async move {
            let mut interval = time::interval(TICK_INTERVAL);
            // Saltar el primer tick inmediato para no forzar carga de métricas
            // antes de que la UI esté lista.
            interval.tick().await;
            loop {
                interval.tick().await;
                if tx.send(Event::Tick).is_err() {
                    break;
                }
            }
        });
    }

    rx
}

// ─── Conversión semántica de teclas ───────────────────────────────────────────

/// Acción semántica de alto nivel derivada de un `KeyEvent`.
/// Desacopla `app.rs` de los detalles de crossterm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Quit,
    MoveUp,
    MoveDown,
    Confirm,
    Back,
    Start,
    PauseUnpause,
    Stop,
    Destroy,
    NewDeploy,
    TabNext,
    TabPrev,
    Char(char),
    Backspace,
    Unknown,
}

/// Mapea un `KeyEvent` a su `Action` semántica.
/// Centraliza todos los keybindings en un único lugar.
pub fn key_to_action(key: KeyEvent) -> Action {
    match key.code {
        KeyCode::Char('q') | KeyCode::Char('Q') => Action::Quit,
        KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => Action::Quit,
        KeyCode::Up   => Action::MoveUp,
        KeyCode::Down => Action::MoveDown,
        KeyCode::Enter => Action::Confirm,
        KeyCode::Esc  => Action::Back,
        KeyCode::Char('b') | KeyCode::Char('B') => Action::Back,
        KeyCode::Char('s') | KeyCode::Char('S') => Action::Start,
        KeyCode::Char('p') | KeyCode::Char('P') => Action::PauseUnpause,
        KeyCode::Char('x') | KeyCode::Char('X') => Action::Stop,
        KeyCode::Char('d') | KeyCode::Char('D') => Action::Destroy,
        KeyCode::Char('n') | KeyCode::Char('N') => Action::NewDeploy,
        KeyCode::Tab    => Action::TabNext,
        KeyCode::BackTab => Action::TabPrev,
        KeyCode::Backspace => Action::Backspace,
        KeyCode::Char(c)   => Action::Char(c),
        _ => Action::Unknown,
    }
}
