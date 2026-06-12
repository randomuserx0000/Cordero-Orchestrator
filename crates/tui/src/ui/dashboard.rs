//! Vista Dashboard — tabla de instancias con métricas en tiempo real.
//!
//! Este software está destinado exclusivamente a investigación de seguridad
//! autorizada y operaciones defensivas. Los usuarios deben tener autorización
//! explícita antes de desplegarlo en cualquier sistema objetivo.
//!
//! # Layout
//!
//! ```
//! ┌─ Cordero Orchestrator ──────────────────────────────────┐
//! │  Header con título y nombre del backend                  │
//! ├─────────────────────────────────────────────────────────┤
//! │  Tabla: ID | Nombre | Estado | CPU% | MEM | Uptime      │
//! │  (filas coloreadas según estado)                         │
//! ├─────────────────────────────────────────────────────────┤
//! │  Status bar (mensaje de feedback)                        │
//! ├─────────────────────────────────────────────────────────┤
//! │  Footer con keybindings                                  │
//! └─────────────────────────────────────────────────────────┘
//! ```

use ratatui::layout::{Alignment, Constraint, Direction, Layout};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Paragraph, Row, Table, TableState,
};
use ratatui::Frame;

use cordero_hypervisor::types::UnikernelState;

use crate::app::{App, InstanceRow};
use crate::ui::{format_bytes, format_uptime, state_color, state_label};
use ratatui::style::Color;

pub fn render(frame: &mut Frame, app: &App) {
    let area = frame.area();

    // ── Layout vertical: header / tabla / status / footer ────────────────
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // header
            Constraint::Min(5),    // tabla
            Constraint::Length(1), // status
            Constraint::Length(3), // footer keybindings
        ])
        .split(area);

    render_header(frame, app, chunks[0]);
    render_table(frame, app, chunks[1]);
    render_status(frame, app, chunks[2]);
    render_footer(frame, chunks[3]);
}

fn render_header(frame: &mut Frame, app: &App, area: ratatui::layout::Rect) {
    let backend_label = format!(" backend: {} ", app.backend_display());
    let title = Line::from(vec![
        Span::styled(
            " CORDERO ORCHESTRATOR ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            backend_label,
            Style::default().fg(Color::DarkGray),
        ),
    ]);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan));
    let paragraph = Paragraph::new(title)
        .block(block)
        .alignment(Alignment::Center);
    frame.render_widget(paragraph, area);
}

fn render_table(frame: &mut Frame, app: &App, area: ratatui::layout::Rect) {
    let header_cells = ["ID", "Nombre", "Estado", "CPU%", "Memoria", "Uptime"]
        .iter()
        .map(|h| {
            Cell::from(*h).style(
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
            )
        });
    let header = Row::new(header_cells).height(1).bottom_margin(1);

    let rows: Vec<Row> = app
        .instances
        .iter()
        .enumerate()
        .map(|(i, row)| build_row(row, i == app.selected))
        .collect();

    let widths = [
        Constraint::Length(10),  // ID (short)
        Constraint::Length(20),  // Nombre
        Constraint::Length(10),  // Estado
        Constraint::Length(8),   // CPU%
        Constraint::Length(14),  // Memoria
        Constraint::Length(12),  // Uptime
    ];

    let table = Table::new(rows, widths)
        .header(header)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Instancias ")
                .border_style(Style::default().fg(Color::DarkGray)),
        )
        .row_highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol(">> ");

    // Usamos un TableState temporal solo para highlight
    let mut state = TableState::default();
    if !app.instances.is_empty() {
        state.select(Some(app.selected));
    }

    frame.render_stateful_widget(table, area, &mut state);
}

fn build_row(row: &InstanceRow, _selected: bool) -> Row<'_> {
    let id_short = row.spec.id.to_string()[..8].to_string();
    let state_col = state_label(&row.state);
    let color = state_color(&row.state);

    let (cpu_str, mem_str, uptime_str) = match &row.metrics {
        Some(m) => {
            let cpu = format!("{:.1}%", m.cpu_percent);
            let mem = format!(
                "{}/{}",
                format_bytes(m.memory_used_bytes),
                format_bytes(m.memory_limit_bytes)
            );
            let up = format_uptime(m.uptime_secs);
            (cpu, mem, up)
        }
        None => match &row.state {
            UnikernelState::Stopped
            | UnikernelState::Created
            | UnikernelState::Destroyed => ("-".to_string(), "-".to_string(), "-".to_string()),
            UnikernelState::Failed { .. } => {
                ("ERR".to_string(), "-".to_string(), "-".to_string())
            }
            _ => ("...".to_string(), "...".to_string(), "...".to_string()),
        },
    };

    let cells = vec![
        Cell::from(id_short).style(Style::default().fg(Color::DarkGray)),
        Cell::from(row.spec.name.clone()),
        Cell::from(state_col).style(Style::default().fg(color).add_modifier(Modifier::BOLD)),
        Cell::from(cpu_str),
        Cell::from(mem_str),
        Cell::from(uptime_str),
    ];

    Row::new(cells).height(1)
}

fn render_status(frame: &mut Frame, app: &App, area: ratatui::layout::Rect) {
    let msg = app.status_msg.as_deref().unwrap_or("");
    let color = if msg.contains("Error") || msg.contains("[HYP-") {
        Color::Red
    } else {
        Color::Yellow
    };
    let paragraph = Paragraph::new(Span::styled(
        format!(" {}", msg),
        Style::default().fg(color),
    ));
    frame.render_widget(paragraph, area);
}

fn render_footer(frame: &mut Frame, area: ratatui::layout::Rect) {
    let keys = vec![
        ("[↑↓]", "nav"),
        ("[Enter]", "detalle"),
        ("[s]", "start"),
        ("[p]", "pause"),
        ("[x]", "stop"),
        ("[d]", "destroy"),
        ("[n]", "nuevo"),
        ("[q]", "salir"),
    ];

    let spans: Vec<Span> = keys
        .iter()
        .flat_map(|(k, v)| {
            vec![
                Span::styled(*k, Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
                Span::styled(
                    format!(" {} ", v),
                    Style::default().fg(Color::DarkGray),
                ),
            ]
        })
        .collect();

    let line = Line::from(spans);
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray));
    let paragraph = Paragraph::new(line).block(block);
    frame.render_widget(paragraph, area);
}

// Extensión de App para el nombre del backend
impl App {
    pub fn backend_display(&self) -> &str {
        self.backend_name_inner()
    }
}
