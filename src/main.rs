use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::process::Command;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use if_addrs::{IfAddr, get_if_addrs};
use ipnet::Ipv4Net;
use ratatui::prelude::*;
use ratatui::widgets::*;
use serde::{Deserialize, Serialize};
use xdg::BaseDirectories;

const APP_PREFIX: &str = "revelio-nexus";
const CONFIG_FILE_NAME: &str = "config.toml";

#[derive(Debug, Clone)]
struct InterfaceNetwork {
    name: String,
    ip: Ipv4Addr,
    netmask: Ipv4Addr,
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct AppConfig {
    #[serde(default)]
    interfaces: InterfacesConfig,
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct InterfacesConfig {
    #[serde(default)]
    list: Vec<String>,
}

enum ScanEvent {
    HostUp(String),
    Done {
        scanned: usize,
        alive: usize,
        elapsed: Duration,
    },
}

struct TabState {
    scan_results: Vec<String>,
    status: String,
    scanning: bool,
    scan_rx: Option<Receiver<ScanEvent>>,
}

struct App {
    tabs: Vec<String>,
    selected_tab: usize,
    networks_by_name: HashMap<String, InterfaceNetwork>,
    tab_states: Vec<TabState>,
}

impl App {
    fn new(tabs: Vec<String>, available_networks: Vec<InterfaceNetwork>) -> Self {
        let mut networks_by_name = HashMap::new();
        for iface in available_networks {
            networks_by_name.insert(iface.name.clone(), iface);
        }

        let tab_states = tabs
            .iter()
            .map(|tab_name| {
                let status = if networks_by_name.contains_key(tab_name) {
                    "Press Enter or s to scan this interface.".to_string()
                } else {
                    format!("Interface '{tab_name}' is not currently available.")
                };
                TabState {
                    scan_results: Vec::new(),
                    status,
                    scanning: false,
                    scan_rx: None,
                }
            })
            .collect();

        Self {
            tabs,
            selected_tab: 0,
            networks_by_name,
            tab_states,
        }
    }

    fn current_tab_name(&self) -> Option<&str> {
        self.tabs.get(self.selected_tab).map(String::as_str)
    }

    fn current_tab_state(&self) -> Option<&TabState> {
        self.tab_states.get(self.selected_tab)
    }

    fn next_tab(&mut self) {
        if self.tabs.is_empty() {
            return;
        }
        self.selected_tab = (self.selected_tab + 1) % self.tabs.len();
    }

    fn previous_tab(&mut self) {
        if self.tabs.is_empty() {
            return;
        }
        self.selected_tab = if self.selected_tab == 0 {
            self.tabs.len() - 1
        } else {
            self.selected_tab - 1
        };
    }

    fn start_scan(&mut self) {
        let Some(tab_name) = self.current_tab_name().map(str::to_string) else {
            return;
        };

        let Some(tab_state) = self.tab_states.get_mut(self.selected_tab) else {
            return;
        };
        if tab_state.scanning {
            return;
        }

        let Some(iface) = self.networks_by_name.get(&tab_name).cloned() else {
            tab_state.status = format!("Interface '{tab_name}' is not currently available.");
            return;
        };

        let Ok(net) = Ipv4Net::with_netmask(iface.ip, iface.netmask) else {
            tab_state.status = format!("Could not compute subnet for '{}'.", iface.name);
            return;
        };

        let (tx, rx) = mpsc::channel();
        tab_state.scan_results.clear();
        tab_state.status = format!("Scanning {} in subnet {}...", iface.name, net);
        tab_state.scanning = true;
        tab_state.scan_rx = Some(rx);

        thread::spawn(move || {
            scan_subnet(net, tx);
        });
    }

    fn process_scan_events(&mut self) {
        for tab_state in &mut self.tab_states {
            let mut finished = false;

            if let Some(rx) = &tab_state.scan_rx {
                while let Ok(evt) = rx.try_recv() {
                    match evt {
                        ScanEvent::HostUp(host) => tab_state.scan_results.push(host),
                        ScanEvent::Done {
                            scanned,
                            alive,
                            elapsed,
                        } => {
                            tab_state.status = format!(
                                "Scan complete: {alive} hosts up out of {scanned} in {:.2?}.",
                                elapsed
                            );
                            finished = true;
                        }
                    }
                }
            }

            if finished {
                tab_state.scanning = false;
                tab_state.scan_rx = None;
            }
        }
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let available_interfaces = get_available_ipv4_interfaces()?;
    let config = load_or_create_config(&available_interfaces)?;

    let tabs = if config.interfaces.list.is_empty() {
        available_interfaces
            .iter()
            .map(|iface| iface.name.clone())
            .collect()
    } else {
        config.interfaces.list
    };

    run_tui(App::new(tabs, available_interfaces))
}

fn get_available_ipv4_interfaces() -> Result<Vec<InterfaceNetwork>, Box<dyn Error>> {
    let mut unique_names = HashSet::new();
    let mut interfaces = Vec::new();

    for iface in get_if_addrs()? {
        let name = iface.name.clone();
        if unique_names.contains(&name) {
            continue;
        }

        if let IfAddr::V4(v4) = iface.addr {
            unique_names.insert(name.clone());
            interfaces.push(InterfaceNetwork {
                name,
                ip: v4.ip,
                netmask: v4.netmask,
            });
        }
    }

    interfaces.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(interfaces)
}

fn load_or_create_config(interfaces: &[InterfaceNetwork]) -> Result<AppConfig, Box<dyn Error>> {
    let xdg = BaseDirectories::with_prefix(APP_PREFIX)?;

    if let Some(path) = xdg.find_config_file(CONFIG_FILE_NAME) {
        let raw = fs::read_to_string(path)?;
        let config: AppConfig = toml::from_str(&raw)?;
        return Ok(config);
    }

    let config = AppConfig {
        interfaces: InterfacesConfig {
            list: interfaces.iter().map(|iface| iface.name.clone()).collect(),
        },
    };

    let path = xdg.place_config_file(CONFIG_FILE_NAME)?;
    let raw = toml::to_string_pretty(&config)?;
    fs::write(path, raw)?;

    Ok(config)
}

fn scan_subnet(net: Ipv4Net, tx: Sender<ScanEvent>) {
    let start = Instant::now();
    let mut scanned = 0usize;
    let mut alive = 0usize;

    for host in net.hosts() {
        scanned += 1;
        if ping_host(host) {
            alive += 1;
            let _ = tx.send(ScanEvent::HostUp(host.to_string()));
        }
    }

    let _ = tx.send(ScanEvent::Done {
        scanned,
        alive,
        elapsed: start.elapsed(),
    });
}

fn ping_host(ip: Ipv4Addr) -> bool {
    match Command::new("ping")
        .arg("-n")
        .arg("-c")
        .arg("1")
        .arg("-W")
        .arg("1")
        .arg(ip.to_string())
        .output()
    {
        Ok(output) => output.status.success(),
        Err(_) => false,
    }
}

fn run_tui(mut app: App) -> Result<(), Box<dyn Error>> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;

    let backend = ratatui::backend::CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let result = run_event_loop(&mut terminal, &mut app);

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    result
}

fn run_event_loop(
    terminal: &mut Terminal<ratatui::backend::CrosstermBackend<io::Stdout>>,
    app: &mut App,
) -> Result<(), Box<dyn Error>> {
    loop {
        app.process_scan_events();
        terminal.draw(|frame| draw_ui(frame, app))?;

        if event::poll(Duration::from_millis(100))?
            && let Event::Key(key) = event::read()?
            && key.kind == KeyEventKind::Press
        {
            match key.code {
                KeyCode::Char('q') | KeyCode::Esc => return Ok(()),
                KeyCode::Left => app.previous_tab(),
                KeyCode::Right | KeyCode::Tab => app.next_tab(),
                KeyCode::Enter | KeyCode::Char('s') => app.start_scan(),
                _ => {}
            }
        }
    }
}

fn draw_ui(frame: &mut Frame, app: &App) {
    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Min(3),
            Constraint::Length(2),
        ])
        .split(frame.area());

    let tab_titles: Vec<Line> = app.tabs.iter().map(|name| Line::from(name.as_str())).collect();
    let tabs = Tabs::new(tab_titles)
        .block(Block::default().borders(Borders::ALL).title("Interfaces"))
        .select(app.selected_tab.min(app.tabs.len().saturating_sub(1)))
        .style(Style::default().fg(Color::White))
        .highlight_style(Style::default().fg(Color::Black).bg(Color::Cyan).bold());
    frame.render_widget(tabs, layout[0]);

    let active_tab_state = app.current_tab_state();
    let is_scanning = active_tab_state.is_some_and(|state| state.scanning);
    let button_style = if is_scanning {
        Style::default().fg(Color::Yellow)
    } else {
        Style::default().fg(Color::Green).bold()
    };
    let top_bar = Paragraph::new(Line::from(vec![Span::styled(
        if is_scanning {
            "[ Scanning... ]"
        } else {
            "[ Scan ]"
        },
        button_style,
    )]))
    .block(Block::default().borders(Borders::ALL).title("Actions"));
    frame.render_widget(top_bar, layout[1]);

    let body_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(4), Constraint::Min(3)])
        .split(layout[2]);

    let status_text = active_tab_state
        .map(|state| state.status.as_str())
        .unwrap_or("No interfaces configured. Edit the config file and restart.");

    let info_lines = if let Some(name) = app.current_tab_name() {
        if let Some(iface) = app.networks_by_name.get(name) {
            vec![
                Line::from(format!("Interface: {}", iface.name)),
                Line::from(format!("IPv4: {}  Netmask: {}", iface.ip, iface.netmask)),
                Line::from(status_text),
            ]
        } else {
            vec![
                Line::from(format!("Interface: {name}")),
                Line::from("IPv4: not available"),
                Line::from(status_text),
            ]
        }
    } else {
        vec![
            Line::from("Interface: none"),
            Line::from("IPv4: n/a"),
            Line::from(status_text),
        ]
    };

    let info = Paragraph::new(info_lines)
        .block(Block::default().borders(Borders::ALL).title("Current"))
        .wrap(Wrap { trim: true });
    frame.render_widget(info, body_chunks[0]);

    let hosts: Vec<ListItem> = active_tab_state
        .map(|state| {
            state
                .scan_results
                .iter()
                .map(|host| ListItem::new(host.as_str()))
                .collect()
        })
        .unwrap_or_default();
    let list = List::new(hosts).block(Block::default().borders(Borders::ALL).title("Hosts Up"));
    frame.render_widget(list, body_chunks[1]);

    let footer = Paragraph::new("Left/Right/Tab: switch interface | Enter or s: scan | q/Esc: quit")
        .style(Style::default().fg(Color::DarkGray));
    frame.render_widget(footer, layout[3]);
}
