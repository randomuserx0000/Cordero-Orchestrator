//! Vista de formulario de deploy de un nuevo unikernel.
//!
//! Este software está destinado exclusivamente a investigación de seguridad
//! autorizada y operaciones defensivas. Los usuarios deben tener autorización
//! explícita antes de desplegarlo en cualquier sistema objetivo.
//!
//! # Modelo de validación
//!
//! La validación completa se realiza en `DeployForm::build_spec()` al confirmar.
//! Cada campo es texto libre mientras se edita; se valida solo al enviar.
//! Esto es fail-closed: si hay cualquier error de parsing, el deploy no procede.
//!
//! # Keybindings
//!
//! - Tab / Shift-Tab : mover entre campos
//! - Enter en campo N (no último) : avanzar al siguiente campo
//! - Enter en último campo : ejecutar deploy
//! - Esc : cancelar y volver al dashboard

use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};
use ratatui::Frame;

use crate::app::{App, DeployForm};

pub fn render(frame: &mut Frame, app: &App) {
    let area = frame.area();

    // Centrar el formulario
    let form_width = area.width.min(70);
    let form_height = 24u16;
    let x = area.x + (area.width.saturating_sub(form_width)) / 2;
    let y = area.y + (area.height.saturating_sub(form_height)) / 2;
    let form_area = Rect {
        x,
        y,
        width: form_width,
        height: form_height.min(area.height),
    };

    let outer_block = Block::default()
        .borders(Borders::ALL)
        .title(" Nuevo Deploy ")
        .border_style(Style::default().fg(Color::Cyan));

    let inner = outer_block.inner(form_area);
    frame.render_widget(outer_block, form_area);

    // Layout del inner: título + 8 campos + error + footer
    let field_height: u16 = 2;
    let mut constraints: Vec<Constraint> = vec![
        Constraint::Length(1), // subtitulo
        Constraint::Length(1), // espacio
    ];
    for _ in 0..DeployForm::FIELD_COUNT {
        constraints.push(Constraint::Length(field_height));
    }
    constraints.push(Constraint::Length(1)); // espacio
    constraints.push(Constraint::Length(1)); // error
    constraints.push(Constraint::Length(1)); // footer

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(constraints)
        .split(inner);

    // Subtítulo
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            "Completa los campos y pulsa Enter en el ultimo para desplegar",
            Style::default().fg(Color::DarkGray),
        )))
        .alignment(Alignment::Center),
        chunks[0],
    );

    // Campos (offset = 2 en chunks)
    let form = &app.deploy_form;
    for i in 0..DeployForm::FIELD_COUNT {
        let chunk = chunks[i + 2];
        render_field(frame, form, i, chunk);
    }

    // Error
    let error_chunk = chunks[2 + DeployForm::FIELD_COUNT + 1];
    if let Some(err) = &form.error {
        frame.render_widget(
            Paragraph::new(Line::from(Span::styled(
                format!(" Error: {}", err),
                Style::default().fg(Color::Red),
            ))),
            error_chunk,
        );
    }

    // Footer
    let footer_chunk = chunks[2 + DeployForm::FIELD_COUNT + 2];
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("[Tab]", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
            Span::styled(" siguiente  ", Style::default().fg(Color::DarkGray)),
            Span::styled("[Shift+Tab]", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
            Span::styled(" anterior  ", Style::default().fg(Color::DarkGray)),
            Span::styled("[Esc]", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
            Span::styled(" cancelar", Style::default().fg(Color::DarkGray)),
        ])),
        footer_chunk,
    );
}

fn render_field(frame: &mut Frame, form: &DeployForm, idx: usize, area: Rect) {
    let is_focused = form.focused == idx;
    let label = DeployForm::field_label(idx);
    let value = form.field_value(idx);

    // Cursor visual: solo en campo activo
    let display_value = if is_focused {
        format!("{}_", value)
    } else {
        value.to_string()
    };

    let label_style = if is_focused {
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::DarkGray)
    };

    let value_style = if is_focused {
        Style::default().fg(Color::White)
    } else {
        Style::default().fg(Color::Gray)
    };

    let chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(16), Constraint::Min(1)])
        .split(area);

    // Label
    frame.render_widget(
        Paragraph::new(Span::styled(
            format!("{:>14}: ", label),
            label_style,
        )),
        chunks[0],
    );

    // Value con borde inferior si está enfocado
    let value_widget = if is_focused {
        Paragraph::new(Span::styled(display_value, value_style))
            .block(
                Block::default()
                    .borders(Borders::BOTTOM)
                    .border_style(Style::default().fg(Color::Cyan)),
            )
    } else {
        Paragraph::new(Span::styled(display_value, value_style))
    };

    frame.render_widget(value_widget, chunks[1]);
}
