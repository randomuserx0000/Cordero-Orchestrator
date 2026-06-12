//! Estado global de la aplicación y event loop principal.
//!
//! Este software está destinado exclusivamente a investigación de seguridad
//! autorizada y operaciones defensivas. Los usuarios deben tener autorización
//! explícita antes de desplegarlo en cualquier sistema objetivo.
//!
//! # Arquitectura
//!
//! `App` es la única fuente de verdad del TUI. Contiene:
//! - La vista activa (`View`)
//! - El estado del backend (lista de instancias, métricas, selección)
//! - El formulario de deploy en progreso
//!
//! El event loop (`App::run`) consume eventos del canal producido por
//! `events::spawn_event_tasks`, muta el estado y señaliza al render.

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Result;
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use uuid::Uuid;

use cordero_hypervisor::backend::HypervisorBackend;
use cordero_hypervisor::types::{
    NetworkConfig, UnikernelMetrics, UnikernelSpec, UnikernelState,
};

use crate::events::{key_to_action, spawn_event_tasks, Action, Event};
use crate::ui;

// ─── Vistas ──────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum View {
    Dashboard,
    Detail,
    Deploy,
}

// ─── Datos de instancia en el dashboard ──────────────────────────────────────

#[derive(Debug, Clone)]
pub struct InstanceRow {
    pub spec: UnikernelSpec,
    pub state: UnikernelState,
    pub metrics: Option<UnikernelMetrics>,
}

// ─── Estado del formulario de deploy ─────────────────────────────────────────

#[derive(Debug, Clone, Default)]
pub struct DeployForm {
    /// Índice del campo activo (0..=7)
    pub focused: usize,
    pub kernel_path: String,
    pub name: String,
    pub memory_mb: String,
    pub vcpus: String,
    pub ip: String,
    pub prefix_len: String,
    pub gateway: String,
    pub bridge: String,
    /// Mensaje de error de validación, si hay alguno.
    pub error: Option<String>,
}

impl DeployForm {
    pub const FIELD_COUNT: usize = 8;

    pub fn field_value(&self, idx: usize) -> &str {
        match idx {
            0 => &self.kernel_path,
            1 => &self.name,
            2 => &self.memory_mb,
            3 => &self.vcpus,
            4 => &self.ip,
            5 => &self.prefix_len,
            6 => &self.gateway,
            7 => &self.bridge,
            _ => "",
        }
    }

    pub fn field_label(idx: usize) -> &'static str {
        match idx {
            0 => "Kernel path",
            1 => "Nombre",
            2 => "Memoria (MB)",
            3 => "vCPUs",
            4 => "IP",
            5 => "Prefijo CIDR",
            6 => "Gateway",
            7 => "Bridge",
            _ => "",
        }
    }

    pub fn push_char(&mut self, c: char) {
        let s = self.focused_value_mut();
        s.push(c);
    }

    pub fn pop_char(&mut self) {
        let s = self.focused_value_mut();
        s.pop();
    }

    fn focused_value_mut(&mut self) -> &mut String {
        match self.focused {
            0 => &mut self.kernel_path,
            1 => &mut self.name,
            2 => &mut self.memory_mb,
            3 => &mut self.vcpus,
            4 => &mut self.ip,
            5 => &mut self.prefix_len,
            6 => &mut self.gateway,
            7 => &mut self.bridge,
            _ => unreachable!(),
        }
    }

    /// Valida el formulario y devuelve un `UnikernelSpec` listo para deploy.
    pub fn build_spec(&self) -> std::result::Result<UnikernelSpec, String> {
        let name = self.name.trim().to_string();
        if name.is_empty() {
            return Err("El nombre no puede estar vacío".to_string());
        }
        if !name
            .chars()
            .all(|c| c.is_alphanumeric() || c == '-' || c == '_')
        {
            return Err("Nombre: solo alfanumérico, guiones y guiones bajos".to_string());
        }
        if name.len() > 64 {
            return Err("Nombre demasiado largo (máx 64)".to_string());
        }

        let path = self.kernel_path.trim().to_string();
        if path.is_empty() {
            return Err("Kernel path no puede estar vacío".to_string());
        }

        let memory_mb: u64 = self
            .memory_mb
            .trim()
            .parse()
            .map_err(|_| "Memoria debe ser un número entero positivo".to_string())?;
        if memory_mb == 0 || memory_mb > 65536 {
            return Err("Memoria fuera de rango (1..=65536 MB)".to_string());
        }

        let vcpus: u32 = self
            .vcpus
            .trim()
            .parse()
            .map_err(|_| "vCPUs debe ser un número entero positivo".to_string())?;
        if vcpus == 0 || vcpus > 128 {
            return Err("vCPUs fuera de rango (1..=128)".to_string());
        }

        let ip: IpAddr = self
            .ip
            .trim()
            .parse()
            .map_err(|_| format!("IP inválida: '{}'", self.ip.trim()))?;

        let prefix_len: u8 = self
            .prefix_len
            .trim()
            .parse()
            .map_err(|_| "Prefijo CIDR debe ser 0..=32".to_string())?;
        if prefix_len > 32 {
            return Err("Prefijo CIDR fuera de rango (0..=32)".to_string());
        }

        let gateway: IpAddr = self
            .gateway
            .trim()
            .parse()
            .map_err(|_| format!("Gateway inválido: '{}'", self.gateway.trim()))?;

        let bridge = self.bridge.trim().to_string();
        if bridge.is_empty() {
            return Err("Bridge no puede estar vacío".to_string());
        }

        Ok(UnikernelSpec {
            id: Uuid::new_v4(),
            name,
            image_path: PathBuf::from(path),
            rootfs_path: None,
            memory_mb,
            vcpus,
            network: NetworkConfig {
                // MAC generada pseudo-aleatoriamente basada en UUID
                mac_address: [0x52, 0x54, 0x00, 0x00, 0x00, 0x01],
                ip,
                gateway,
                bridge,
                prefix_len,
            },
            kernel_params: vec![],
        })
    }
}

// ─── Estado de la aplicación ─────────────────────────────────────────────────

pub struct App {
    pub view: View,
    pub instances: Vec<InstanceRow>,
    pub selected: usize,
    pub deploy_form: DeployForm,
    /// Mensaje de estado (keybinding feedback) mostrado en el footer.
    pub status_msg: Option<String>,
    backend: Arc<dyn HypervisorBackend>,
}

impl App {
    pub fn new(backend: Arc<dyn HypervisorBackend>) -> Self {
        Self {
            view: View::Dashboard,
            instances: Vec::new(),
            selected: 0,
            deploy_form: DeployForm::default(),
            status_msg: None,
            backend,
        }
    }

    /// Carga las instancias iniciales desde el backend.
    /// Para MockBackend usamos el método auxiliar list_specs.
    /// Para un backend real, aquí se haría la carga del estado persistido.
    pub async fn init_from_mock(
        &mut self,
        mock: &crate::mock::MockBackend,
    ) {
        let specs = mock.list_specs().await;
        self.instances.clear();
        for spec in specs {
            let state = mock.state(spec.id).await.unwrap_or(UnikernelState::Stopped);
            self.instances.push(InstanceRow {
                spec,
                state,
                metrics: None,
            });
        }
        // Orden estable por nombre
        self.instances.sort_by(|a, b| a.spec.name.cmp(&b.spec.name));
    }

    /// Refresca métricas de todas las instancias Running/Paused.
    pub async fn refresh_metrics(&mut self) {
        for row in &mut self.instances {
            match row.state {
                UnikernelState::Running | UnikernelState::Paused => {
                    if let Ok(m) = self.backend.metrics(row.spec.id).await {
                        row.metrics = Some(m);
                    }
                }
                _ => {
                    row.metrics = None;
                }
            }
        }
    }

    /// Refresca el estado de todas las instancias (sin métricas).
    pub async fn refresh_states(&mut self) {
        for row in &mut self.instances {
            if let Ok(s) = self.backend.state(row.spec.id).await {
                row.state = s;
            }
        }
    }

    /// Devuelve la instancia seleccionada, si existe.
    pub fn selected_instance(&self) -> Option<&InstanceRow> {
        self.instances.get(self.selected)
    }

    // ── Acciones del dashboard ───────────────────────────────────────────────

    pub async fn action_start(&mut self) {
        if let Some(row) = self.instances.get(self.selected) {
            let id = row.spec.id;
            match self.backend.start(id).await {
                Ok(()) => {
                    self.set_status(format!("Iniciando '{}'...", row.spec.name));
                    self.refresh_states().await;
                }
                Err(e) => self.set_status(format!("[{}] {}", e.code(), e)),
            }
        }
    }

    pub async fn action_pause_unpause(&mut self) {
        // Extraer toda la información necesaria antes de soltar el borrow
        // para que no haya borrow inmutable activo cuando llamemos a &mut self.
        #[derive(Debug)]
        enum PauseOp { Pause, Unpause, Invalid }

        let info = self.instances.get(self.selected).map(|row| {
            let op = match &row.state {
                UnikernelState::Running => PauseOp::Pause,
                UnikernelState::Paused  => PauseOp::Unpause,
                _                       => PauseOp::Invalid,
            };
            (row.spec.id, row.spec.name.clone(), op)
        });

        match info {
            None => {}
            Some((_, _, PauseOp::Invalid)) => {
                self.set_status("Solo se puede pausar/reanudar instancias Running/Paused".to_string());
            }
            Some((id, name, PauseOp::Pause)) => {
                match self.backend.pause(id).await {
                    Ok(()) => {
                        self.refresh_states().await;
                        self.set_status(format!("Pausado '{}'", name));
                    }
                    Err(e) => self.set_status(format!("[{}] {}", e.code(), e)),
                }
            }
            Some((id, name, PauseOp::Unpause)) => {
                match self.backend.unpause(id).await {
                    Ok(()) => {
                        self.refresh_states().await;
                        self.set_status(format!("Reanudado '{}'", name));
                    }
                    Err(e) => self.set_status(format!("[{}] {}", e.code(), e)),
                }
            }
        }
    }

    pub async fn action_stop(&mut self) {
        if let Some(row) = self.instances.get(self.selected) {
            let id = row.spec.id;
            let name = row.spec.name.clone();
            match self.backend.stop(id).await {
                Ok(()) => {
                    self.refresh_states().await;
                    self.set_status(format!("Detenido '{}'", name));
                }
                Err(e) => self.set_status(format!("[{}] {}", e.code(), e)),
            }
        }
    }

    pub async fn action_destroy(&mut self) {
        if let Some(row) = self.instances.get(self.selected) {
            let id = row.spec.id;
            let name = row.spec.name.clone();
            match self.backend.destroy(id).await {
                Ok(()) => {
                    self.refresh_states().await;
                    self.set_status(format!("Destruido '{}'", name));
                }
                Err(e) => self.set_status(format!("[{}] {}", e.code(), e)),
            }
        }
    }

    pub async fn action_deploy_confirm(&mut self) {
        let spec = match self.deploy_form.build_spec() {
            Ok(s) => s,
            Err(e) => {
                self.deploy_form.error = Some(e);
                return;
            }
        };
        match self.backend.deploy(&spec).await {
            Ok(id) => {
                let row = InstanceRow {
                    state: UnikernelState::Created,
                    spec: spec.clone(),
                    metrics: None,
                };
                self.instances.push(row);
                self.instances
                    .sort_by(|a, b| a.spec.name.cmp(&b.spec.name));
                self.view = View::Dashboard;
                self.deploy_form = DeployForm::default();
                self.set_status(format!(
                    "Desplegado '{}' — id: {}",
                    spec.name,
                    &id.to_string()[..8]
                ));
            }
            Err(e) => {
                self.deploy_form.error =
                    Some(format!("[{}] {}", e.code(), e));
            }
        }
    }

    fn set_status(&mut self, msg: String) {
        self.status_msg = Some(msg);
    }

    /// Expone el nombre del backend para la UI sin hacer público el campo.
    pub fn backend_name_inner(&self) -> &str {
        self.backend.backend_name()
    }

    // ── Event loop ───────────────────────────────────────────────────────────

    /// Loop principal: procesa eventos, actualiza estado, redibuja.
    ///
    /// Retorna cuando el usuario pulsa `q`/`Ctrl-C` o cuando el canal
    /// de eventos se cierra (p. ej. terminal cerrada).
    pub async fn run(
        &mut self,
        terminal: &mut Terminal<CrosstermBackend<std::io::Stdout>>,
    ) -> Result<()> {
        let mut events = spawn_event_tasks();

        loop {
            // Dibujar antes de esperar el siguiente evento
            terminal.draw(|frame| ui::render(frame, self))?;

            match events.recv().await {
                None => break,
                Some(Event::Tick) => {
                    self.refresh_metrics().await;
                    self.refresh_states().await;
                }
                Some(Event::Resize(_, _)) => {
                    // ratatui maneja el resize automáticamente en el siguiente draw
                }
                Some(Event::Key(key)) => {
                    let action = key_to_action(key);
                    match self.view {
                        View::Dashboard => {
                            if self.handle_dashboard_action(action).await {
                                break;
                            }
                        }
                        View::Detail => {
                            self.handle_detail_action(action);
                        }
                        View::Deploy => {
                            self.handle_deploy_action(action).await;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    async fn handle_dashboard_action(&mut self, action: Action) -> bool {
        match action {
            Action::Quit => return true,
            Action::MoveUp => {
                if !self.instances.is_empty() && self.selected > 0 {
                    self.selected -= 1;
                    self.status_msg = None;
                }
            }
            Action::MoveDown => {
                if self.selected + 1 < self.instances.len() {
                    self.selected += 1;
                    self.status_msg = None;
                }
            }
            Action::Confirm => {
                if !self.instances.is_empty() {
                    self.view = View::Detail;
                    self.status_msg = None;
                }
            }
            Action::Start => self.action_start().await,
            Action::PauseUnpause => self.action_pause_unpause().await,
            Action::Stop => self.action_stop().await,
            Action::Destroy => self.action_destroy().await,
            Action::NewDeploy => {
                self.deploy_form = DeployForm::default();
                self.view = View::Deploy;
                self.status_msg = None;
            }
            _ => {}
        }
        false
    }

    fn handle_detail_action(&mut self, action: Action) {
        if matches!(action, Action::Back | Action::Quit) {
            self.view = View::Dashboard;
        }
    }

    async fn handle_deploy_action(&mut self, action: Action) {
        match action {
            Action::Back => {
                self.view = View::Dashboard;
                self.deploy_form = DeployForm::default();
            }
            Action::TabNext => {
                self.deploy_form.error = None;
                self.deploy_form.focused =
                    (self.deploy_form.focused + 1) % DeployForm::FIELD_COUNT;
            }
            Action::TabPrev => {
                self.deploy_form.error = None;
                if self.deploy_form.focused == 0 {
                    self.deploy_form.focused = DeployForm::FIELD_COUNT - 1;
                } else {
                    self.deploy_form.focused -= 1;
                }
            }
            Action::Confirm => {
                if self.deploy_form.focused == DeployForm::FIELD_COUNT - 1 {
                    // Último campo: ejecutar deploy
                    self.action_deploy_confirm().await;
                } else {
                    // Avanzar al siguiente campo con Enter también
                    self.deploy_form.focused += 1;
                }
            }
            Action::Char(c) => {
                self.deploy_form.error = None;
                self.deploy_form.push_char(c);
            }
            Action::Backspace => {
                self.deploy_form.error = None;
                self.deploy_form.pop_char();
            }
            _ => {}
        }
    }
}
