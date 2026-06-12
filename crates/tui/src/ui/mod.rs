//! Módulo de renderizado TUI.
//!
//! Cada submodulo implementa una vista completa. Este módulo expone
//! un único punto de entrada: `render`, que delega según la vista activa.
//!
//! Este software está destinado exclusivamente a investigación de seguridad
//! autorizada y operaciones defensivas. Los usuarios deben tener autorización
//! explícita antes de desplegarlo en cualquier sistema objetivo.

pub mod dashboard;
pub mod deploy;
pub mod detail;

use ratatui::Frame;

use crate::app::{App, View};

/// Punto de entrada único del subsistema de render.
/// Se invoca en cada iteración del event loop.
pub fn render(frame: &mut Frame, app: &App) {
    match app.view {
        View::Dashboard => dashboard::render(frame, app),
        View::Detail => detail::render(frame, app),
        View::Deploy => deploy::render(frame, app),
    }
}

// ─── Paleta de colores compartida ────────────────────────────────────────────

use cordero_hypervisor::types::UnikernelState;
use ratatui::style::Color;

/// Devuelve el color asociado a un estado de unikernel.
/// Consistente entre todas las vistas.
pub fn state_color(state: &UnikernelState) -> Color {
    match state {
        UnikernelState::Running => Color::Green,
        UnikernelState::Paused => Color::Yellow,
        UnikernelState::Failed { .. } => Color::Red,
        UnikernelState::Stopped => Color::DarkGray,
        UnikernelState::Created => Color::Cyan,
        UnikernelState::Destroyed => Color::Magenta,
    }
}

/// Etiqueta de texto corta para un estado.
pub fn state_label(state: &UnikernelState) -> &'static str {
    match state {
        UnikernelState::Running => "Running",
        UnikernelState::Paused => "Paused",
        UnikernelState::Failed { .. } => "Failed",
        UnikernelState::Stopped => "Stopped",
        UnikernelState::Created => "Created",
        UnikernelState::Destroyed => "Destroyed",
    }
}

/// Formatea segundos de uptime a "Xd Yh Zm Ws".
pub fn format_uptime(secs: u64) -> String {
    if secs == 0 {
        return "-".to_string();
    }
    let d = secs / 86400;
    let h = (secs % 86400) / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if d > 0 {
        format!("{}d {}h {}m", d, h, m)
    } else if h > 0 {
        format!("{}h {}m", h, m)
    } else if m > 0 {
        format!("{}m {}s", m, s)
    } else {
        format!("{}s", s)
    }
}

/// Formatea bytes a unidades legibles (B / KB / MB / GB).
pub fn format_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;
    if bytes >= GB {
        format!("{:.1}GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.1}MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.1}KB", bytes as f64 / KB as f64)
    } else {
        format!("{}B", bytes)
    }
}
