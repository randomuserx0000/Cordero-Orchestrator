//! Vista de detalle de una instancia seleccionada.
//!
//! Este software está destinado exclusivamente a investigación de seguridad
//! autorizada y operaciones defensivas. Los usuarios deben tener autorización
//! explícita antes de desplegarlo en cualquier sistema objetivo.
//!
//! # Layout
//!
//! ```
//! ┌─ Detalle: <nombre> ─────────────────────────────────────┐
//! │  Panel superior: ID, nombre, estado, uptime              │
//! ├─────────────────────────────────────────────────────────┤
//! │  Panel central: NetworkConfig                            │
//! ├─────────────────────────────────────────────────────────┤
//! │  Panel inferior: UnikernelSpec (kernel, mem, vcpus)      │
//! ├─────────────────────────────────────────────────────────┤
//! │  Footer: [Esc/b] volver                                  │
//! └─────────────────────────────────────────────────────────┘
//! ```

use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};
use ratatui::Frame;

use cordero_hypervisor::types::UnikernelState;

use crate::app::App;
use crate::ui::{format_bytes, format_uptime, state_color, state_label};

pub fn render(frame: &mut Frame, app: &App) {
    let area = frame.area();

    let Some(row) = app.selected_instance() else {
        // No debería ocurrir: si no hay selección, la acción Detail no se activa.
        return;
    };

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(6),  // info general
            Constraint::Length(8),  // red
            Constraint::Min(6),     // spec
            Constraint::Length(3),  // footer
        ])
        .split(area);

    // ── Panel superior: info general ─────────────────────────────────────
    let color = state_color(&row.state);
    let state_str = match &row.state {
        UnikernelState::Failed { reason } => format!("Failed: {}", reason),
        other => state_label(other).to_string(),
    };

    let (uptime_str, cpu_str, mem_str) = match &row.metrics {
        Some(m) => (
            format_uptime(m.uptime_secs),
            format!("{:.2}%", m.cpu_percent),
            format!(
                "{} / {}",
                format_bytes(m.memory_used_bytes),
                format_bytes(m.memory_limit_bytes)
            ),
        ),
        None => ("-".to_string(), "-".to_string(), "-".to_string()),
    };

    let info_lines = vec![
        Line::from(vec![
            kv_key("  ID          : "),
            kv_val(&row.spec.id.to_string()),
        ]),
        Line::from(vec![
            kv_key("  Nombre      : "),
            kv_val(&row.spec.name),
        ]),
        Line::from(vec![
            kv_key("  Estado      : "),
            Span::styled(
                state_str,
                Style::default().fg(color).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            kv_key("  Uptime      : "),
            kv_val(&uptime_str),
        ]),
        Line::from(vec![
            kv_key("  CPU         : "),
            kv_val(&cpu_str),
            Span::raw("   "),
            kv_key("Memoria: "),
            kv_val(&mem_str),
        ]),
    ];

    let info_block = Block::default()
        .borders(Borders::ALL)
        .title(format!(" Instancia: {} ", row.spec.name))
        .border_style(Style::default().fg(Color::Cyan));
    frame.render_widget(
        Paragraph::new(info_lines).block(info_block),
        chunks[0],
    );

    // ── Panel central: NetworkConfig ─────────────────────────────────────
    let net = &row.spec.network;
    let mac_str = net.mac_string();

    let net_lines = vec![
        Line::from(vec![
            kv_key("  IP          : "),
            kv_val(&format!("{}/{}", net.ip, net.prefix_len)),
        ]),
        Line::from(vec![
            kv_key("  Gateway     : "),
            kv_val(&net.gateway.to_string()),
        ]),
        Line::from(vec![
            kv_key("  Bridge      : "),
            kv_val(&net.bridge),
        ]),
        Line::from(vec![
            kv_key("  MAC         : "),
            kv_val(&mac_str),
        ]),
    ];

    let net_block = Block::default()
        .borders(Borders::ALL)
        .title(" Red ")
        .border_style(Style::default().fg(Color::DarkGray));
    frame.render_widget(
        Paragraph::new(net_lines).block(net_block),
        chunks[1],
    );

    // ── Panel inferior: UnikernelSpec ─────────────────────────────────────
    let params_str = if row.spec.kernel_params.is_empty() {
        "(ninguno)".to_string()
    } else {
        row.spec.kernel_params.join(" ")
    };

    let spec_lines = vec![
        Line::from(vec![
            kv_key("  Kernel      : "),
            kv_val(&row.spec.image_path.display().to_string()),
        ]),
        Line::from(vec![
            kv_key("  Memoria     : "),
            kv_val(&format!("{} MB", row.spec.memory_mb)),
        ]),
        Line::from(vec![
            kv_key("  vCPUs       : "),
            kv_val(&row.spec.vcpus.to_string()),
        ]),
        Line::from(vec![
            kv_key("  Params      : "),
            kv_val(&params_str),
        ]),
    ];

    let spec_block = Block::default()
        .borders(Borders::ALL)
        .title(" Especificacion ")
        .border_style(Style::default().fg(Color::DarkGray));
    frame.render_widget(
        Paragraph::new(spec_lines).block(spec_block),
        chunks[2],
    );

    // ── Footer ────────────────────────────────────────────────────────────
    let footer = Paragraph::new(Line::from(vec![
        Span::styled("[Esc]", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        Span::styled(" / ", Style::default().fg(Color::DarkGray)),
        Span::styled("[b]", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        Span::styled(" volver al dashboard", Style::default().fg(Color::DarkGray)),
    ]))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::DarkGray)),
    );
    frame.render_widget(footer, chunks[3]);
}

fn kv_key(s: &str) -> Span<'static> {
    Span::styled(
        s.to_string(),
        Style::default()
            .fg(Color::DarkGray)
            .add_modifier(Modifier::BOLD),
    )
}

fn kv_val(s: &str) -> Span<'static> {
    Span::styled(s.to_string(), Style::default().fg(Color::White))
}
