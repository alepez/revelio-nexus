use std::collections::{BTreeMap, HashMap, HashSet};
use std::error::Error;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use dns_lookup::lookup_addr;
use if_addrs::{IfAddr, get_if_addrs};
use ipnet::Ipv4Net;
use oui::OuiDatabase;
use ratatui::prelude::*;
use ratatui::widgets::*;
use serde::{Deserialize, Deserializer, Serialize};
use xdg::BaseDirectories;

const APP_PREFIX: &str = "revelio-nexus";
const CONFIG_FILE_NAME: &str = "config.toml";
const STATE_DIR_NAME: &str = "state";

#[derive(Debug, Clone)]
struct InterfaceNetwork {
    name: String,
    ip: Ipv4Addr,
    netmask: Ipv4Addr,
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct AppConfig {
    #[serde(default)]
    interfaces: BTreeMap<String, InterfaceConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scan: Option<ScanConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct ScanConfig {
    #[serde(default)]
    ports: ScanPorts,
    /// Timeout for port scan (time-based). If unset, defaults to 10s + 2s per port (capped).
    #[serde(default, with = "humantime_serde::option")]
    #[serde(skip_serializing_if = "Option::is_none")]
    timeout: Option<Duration>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct ScanPorts {
    /// Comma-separated port list, e.g. "80,22-30,8080"
    #[serde(default)]
    tcp: String,
}

/// Parse a comma-separated port string (e.g. "80,22-30,8080") into a sorted, deduplicated list.
fn parse_ports_from_str(s: &str) -> Vec<u16> {
    let mut out: Vec<u16> = Vec::new();
    for part in s.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((a, b)) = part.split_once('-') {
            if let (Ok(lo), Ok(hi)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                for p in lo..=hi {
                    out.push(p);
                }
            }
        } else if let Ok(p) = part.parse::<u16>() {
            out.push(p);
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
struct InterfaceConfig {
    enabled: bool,
    label: String,
    #[serde(default, with = "humantime_serde::option")]
    #[serde(skip_serializing_if = "Option::is_none")]
    scan_timeout: Option<Duration>,
    #[serde(default = "default_ping_timeout", with = "humantime_serde")]
    ping_timeout: Duration,
    #[serde(default = "default_parallel_probes")]
    parallel_probes: usize,
    #[serde(with = "humantime_serde")]
    reping_period: Duration,
}

#[derive(Debug, Clone, Serialize)]
struct KnownHost {
    address: String,
    hostname: String,
    #[serde(with = "humantime_serde")]
    first_seen_at: SystemTime,
    #[serde(with = "humantime_serde")]
    last_seen_at: SystemTime,
}

#[derive(Debug, Deserialize)]
struct KnownHostCompat {
    address: String,
    hostname: String,
    #[serde(default, with = "humantime_serde::option")]
    first_seen_at: Option<SystemTime>,
    #[serde(default, with = "humantime_serde::option")]
    last_seen_at: Option<SystemTime>,
    #[serde(default, with = "humantime_serde::option")]
    timestamp: Option<SystemTime>,
}

impl<'de> Deserialize<'de> for KnownHost {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let compat = KnownHostCompat::deserialize(deserializer)?;
        let fallback = SystemTime::now();
        let first_seen_at = compat
            .first_seen_at
            .or(compat.timestamp)
            .or(compat.last_seen_at)
            .unwrap_or(fallback);
        let last_seen_at = compat
            .last_seen_at
            .or(compat.timestamp)
            .unwrap_or(first_seen_at);

        Ok(Self {
            address: compat.address,
            hostname: compat.hostname,
            first_seen_at,
            last_seen_at,
        })
    }
}

impl Default for InterfaceConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            label: String::new(),
            scan_timeout: Some(Duration::from_secs(60)),
            ping_timeout: default_ping_timeout(),
            parallel_probes: default_parallel_probes(),
            reping_period: Duration::from_secs(10),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
struct InterfaceState {
    known_hosts: Vec<KnownHost>,
}

#[derive(Debug, Clone)]
struct Tab {
    title: String,
    interface_name: String,
    scan_timeout: Option<Duration>,
    ping_timeout: Duration,
    parallel_probes: usize,
    reping_period: Duration,
}

enum ScanEvent {
    HostPinged {
        ip: String,
        success: bool,
    },
    HostUp {
        ip: String,
        hostname: String,
    },
    Done {
        scanned: usize,
        alive: usize,
        elapsed: Duration,
        timed_out: bool,
    },
}

enum HostPingEvent {
    Result {
        tab_index: usize,
        ip: String,
        success: bool,
    },
}

struct HostRow {
    ip: String,
    hostname: String,
    first_seen_at: SystemTime,
    last_seen_at: SystemTime,
    last_ping_at: Option<Instant>,
    last_ping_success_at: Option<Instant>,
}

struct TabState {
    scan_results: Vec<HostRow>,
    status: String,
    scanning: bool,
    scan_started_at: Option<Instant>,
    scan_rx: Option<Receiver<ScanEvent>>,
    scan_hosts_total: usize,
    scan_hosts_probed: usize,
    last_pinged_host: Option<String>,
    waiting_for_ping_reply: bool,
    last_ping_succeeded: Option<bool>,
    selected_host_index: Option<usize>,
    port_scanning: bool,
    port_scan_started_at: Option<Instant>,
    port_scan_timeout: Option<Duration>,
    port_scan_result: Option<String>,
    /// When set, show a modal dialog with this result; cleared on Enter/Esc.
    port_scan_dialog: Option<String>,
    /// When set, show "enter ports" dialog; the String is the current input. Cleared on Enter/Esc.
    port_scan_prompt: Option<String>,
}

struct App {
    tabs: Vec<Tab>,
    selected_tab: usize,
    networks_by_name: HashMap<String, InterfaceNetwork>,
    tab_states: Vec<TabState>,
    host_ping_tx: Sender<HostPingEvent>,
    host_ping_rx: Receiver<HostPingEvent>,
    port_scan_tx: Sender<(usize, Result<String, String>)>,
    port_scan_rx: Receiver<(usize, Result<String, String>)>,
    started_at: SystemTime,
    /// OUI database for MAC vendor lookup (Wireshark manuf). None if not loaded.
    oui_db: Option<OuiDatabase>,
    scan_config: Option<ScanConfig>,
}

impl App {
    fn new(
        tabs: Vec<Tab>,
        available_networks: Vec<InterfaceNetwork>,
        interface_states: BTreeMap<String, InterfaceState>,
        oui_db: Option<OuiDatabase>,
        scan_config: Option<ScanConfig>,
    ) -> Self {
        let mut networks_by_name = HashMap::new();
        for iface in available_networks {
            networks_by_name.insert(iface.name.clone(), iface);
        }

        let (host_ping_tx, host_ping_rx) = mpsc::channel();
        let (port_scan_tx, port_scan_rx) = mpsc::channel();
        let tab_states = tabs
            .iter()
            .map(|tab| {
                let status = if networks_by_name.contains_key(&tab.interface_name) {
                    "Press Enter or s to scan this interface.".to_string()
                } else {
                    format!(
                        "Interface '{}' is not currently available.",
                        tab.interface_name
                    )
                };
                let scan_results = interface_states
                    .get(&tab.interface_name)
                    .map(|state| {
                        state
                            .known_hosts
                            .iter()
                            .map(|host| HostRow {
                                ip: host.address.clone(),
                                hostname: host.hostname.clone(),
                                first_seen_at: host.first_seen_at,
                                last_seen_at: host.last_seen_at,
                                last_ping_at: None,
                                last_ping_success_at: None,
                            })
                            .collect()
                    })
                    .unwrap_or_default();

                TabState {
                    scan_results,
                    status,
                    scanning: false,
                    scan_started_at: None,
                    scan_rx: None,
                    scan_hosts_total: 0,
                    scan_hosts_probed: 0,
                    last_pinged_host: None,
                    waiting_for_ping_reply: false,
                    last_ping_succeeded: None,
                    selected_host_index: None,
                    port_scanning: false,
                    port_scan_started_at: None,
                    port_scan_timeout: None,
                    port_scan_result: None,
                    port_scan_dialog: None,
                    port_scan_prompt: None,
                }
            })
            .collect();

        Self {
            tabs,
            selected_tab: 0,
            networks_by_name,
            tab_states,
            host_ping_tx,
            host_ping_rx,
            port_scan_tx,
            port_scan_rx,
            started_at: SystemTime::now(),
            oui_db,
            scan_config,
        }
    }

    fn current_tab_name(&self) -> Option<&str> {
        self.tabs
            .get(self.selected_tab)
            .map(|tab| tab.interface_name.as_str())
    }

    fn current_tab(&self) -> Option<&Tab> {
        self.tabs.get(self.selected_tab)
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

    fn current_tab_state_mut(&mut self) -> Option<&mut TabState> {
        self.tab_states.get_mut(self.selected_tab)
    }

    fn select_host(&mut self, index: usize) {
        if let Some(state) = self.current_tab_state_mut() {
            if index < state.scan_results.len() {
                state.selected_host_index = Some(index);
            }
        }
    }

    fn unselect_host(&mut self) {
        if let Some(state) = self.current_tab_state_mut() {
            state.selected_host_index = None;
        }
    }

    fn select_prev_host(&mut self) {
        if let Some(state) = self.current_tab_state() {
            let len = state.scan_results.len();
            if len == 0 {
                self.unselect_host();
                return;
            }
            let i = state.selected_host_index.map_or(len - 1, |i| i.saturating_sub(1));
            self.select_host(i);
        }
    }

    fn select_next_host(&mut self) {
        if let Some(state) = self.current_tab_state() {
            let len = state.scan_results.len();
            if len == 0 {
                self.unselect_host();
                return;
            }
            let i = match state.selected_host_index {
                None => 0,
                Some(i) if i + 1 >= len => len - 1,
                Some(i) => i + 1,
            };
            self.select_host(i);
        }
    }

    fn clear_down_hosts(&mut self) {
        let reping_period = self.current_tab().map(|tab| tab.reping_period);
        let Some(reping_period) = reping_period else { return };
        let Some(tab_state) = self.current_tab_state_mut() else { return };
        let now = Instant::now();
        let selected = tab_state.selected_host_index;
        tab_state.scan_results.retain(|entry| {
            entry
                .last_ping_success_at
                .is_some_and(|pinged| now.duration_since(pinged) <= (reping_period * 2))
        });
        let new_len = tab_state.scan_results.len();
        tab_state.selected_host_index = match selected {
            None => None,
            Some(i) if i >= new_len => if new_len == 0 { None } else { Some(new_len - 1) },
            Some(i) => Some(i),
        };
        tab_state.status = "Cleared down hosts.".to_string();
    }

    fn clear_all_hosts(&mut self) {
        let Some(tab_state) = self.current_tab_state_mut() else { return };
        tab_state.scan_results.clear();
        tab_state.selected_host_index = None;
        tab_state.status = "Cleared all hosts.".to_string();
    }

    fn start_scan(&mut self) {
        let Some(tab) = self.current_tab().cloned() else {
            return;
        };

        let Some(tab_state) = self.tab_states.get_mut(self.selected_tab) else {
            return;
        };
        if tab_state.scanning {
            return;
        }

        let Some(iface) = self.networks_by_name.get(&tab.interface_name).cloned() else {
            tab_state.status = format!(
                "Interface '{}' is not currently available.",
                tab.interface_name
            );
            return;
        };

        let Ok(net) = Ipv4Net::with_netmask(iface.ip, iface.netmask) else {
            tab_state.status = format!("Could not compute subnet for '{}'.", iface.name);
            return;
        };

        let (tx, rx) = mpsc::channel();
        let known_hosts: HashSet<Ipv4Addr> = tab_state
            .scan_results
            .iter()
            .filter_map(|row| row.ip.parse::<Ipv4Addr>().ok())
            .collect();
        let unknown_hosts_total = net
            .hosts()
            .filter(|host| !known_hosts.contains(host))
            .count();
        let timeout_text = tab
            .scan_timeout
            .map(format_duration)
            .unwrap_or_else(|| "none".to_string());
        tab_state.status = format!(
            "Scanning {} in subnet {} (timeout {})...",
            iface.name, net, timeout_text
        );
        tab_state.scanning = true;
        tab_state.scan_started_at = Some(Instant::now());
        tab_state.scan_rx = Some(rx);
        tab_state.scan_hosts_total = unknown_hosts_total;
        tab_state.scan_hosts_probed = 0;

        thread::spawn(move || {
            scan_subnet(
                net,
                &known_hosts,
                tab.scan_timeout,
                tab.ping_timeout,
                tab.parallel_probes,
                tx,
            );
        });
    }

    fn start_port_scan(&mut self) {
        let ports: Option<Vec<u16>> = {
            let Some(tab_state) = self.tab_states.get_mut(self.selected_tab) else {
                return;
            };
            let Some(_selected_idx) = tab_state.selected_host_index else {
                tab_state.status = "Select a host (Up/Down), then press p to port scan.".to_string();
                return;
            };
            if tab_state.scan_results.get(tab_state.selected_host_index.unwrap()).is_none() {
                tab_state.status = "No host selected.".to_string();
                return;
            }
        let ports: Vec<u16> = match self.scan_config.as_ref() {
            Some(scan_config) => parse_ports_from_str(scan_config.ports.tcp.trim()),
            None => Vec::new(),
        };
            if ports.is_empty() {
                tab_state.port_scan_prompt = Some(String::new());
                return;
            }
            Some(ports)
        };
        if let Some(ports) = ports {
            self.run_port_scan_with_ports(ports);
        }
    }

    /// Run port scan for the currently selected host with the given ports.
    fn run_port_scan_with_ports(&mut self, ports: Vec<u16>) {
        let Some(tab_state) = self.tab_states.get_mut(self.selected_tab) else {
            return;
        };
        let Some(selected_idx) = tab_state.selected_host_index else {
            return;
        };
        let Some(entry) = tab_state.scan_results.get(selected_idx) else {
            return;
        };
        let addr: IpAddr = match entry.ip.parse() {
            Ok(a) => a,
            Err(_) => {
                tab_state.status = "Port scan requires an IP address (selected host is not an IP).".to_string();
                return;
            }
        };
        if tab_state.port_scanning {
            return;
        }
        let num_ports = ports.len();
        let timeout = self
            .scan_config
            .as_ref()
            .and_then(|c| c.timeout)
            .unwrap_or_else(|| {
                let base = Duration::from_secs(10);
                let per_port = Duration::from_secs(2);
                base.saturating_add(per_port.saturating_mul(num_ports as u32))
                    .min(Duration::from_secs(300))
            });

        tab_state.port_scanning = true;
        tab_state.port_scan_started_at = Some(Instant::now());
        tab_state.port_scan_timeout = Some(timeout);
        tab_state.port_scan_result = None;
        tab_state.port_scan_dialog = None;
        tab_state.status = format!("Port scanning {} ({} ports)...", entry.ip, num_ports);

        let tab_index = self.selected_tab;
        let tx = self.port_scan_tx.clone();
        let ports_arg = ports
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let addr_str = addr.to_string();
        thread::spawn(move || {
            let result = run_nmap_scan(&addr_str, &ports_arg, timeout);
            let _ = tx.send((tab_index, result));
        });
    }

    fn process_port_scan_events(&mut self) {
        while let Ok((tab_index, result)) = self.port_scan_rx.try_recv() {
            if let Some(tab_state) = self.tab_states.get_mut(tab_index) {
                tab_state.port_scanning = false;
                tab_state.port_scan_started_at = None;
                tab_state.port_scan_timeout = None;
                let text = match &result {
                    Ok(s) => s.clone(),
                    Err(e) => format!("Port scan failed: {}", e),
                };
                tab_state.port_scan_result = Some(text.clone());
                tab_state.port_scan_dialog = Some(text);
                tab_state.status = match &result {
                    Ok(_) => "Port scan complete.".to_string(),
                    Err(_) => "Port scan failed.".to_string(),
                };
            }
        }
    }

    fn process_scan_events(&mut self) {
        for tab_state in &mut self.tab_states {
            let mut finished = false;

            if let Some(rx) = &tab_state.scan_rx {
                while let Ok(evt) = rx.try_recv() {
                    match evt {
                        ScanEvent::HostPinged { ip, success } => {
                            tab_state.last_pinged_host = Some(ip);
                            tab_state.waiting_for_ping_reply = false;
                            tab_state.last_ping_succeeded = Some(success);
                            if tab_state.scan_hosts_probed < tab_state.scan_hosts_total {
                                tab_state.scan_hosts_probed += 1;
                            }
                        }
                        ScanEvent::HostUp { ip, hostname } => {
                            if let Some(existing) =
                                tab_state.scan_results.iter_mut().find(|row| row.ip == ip)
                            {
                                existing.hostname = hostname;
                                existing.last_seen_at = SystemTime::now();
                                let now = Instant::now();
                                existing.last_ping_at = Some(now);
                                existing.last_ping_success_at = Some(now);
                            } else {
                                let now = SystemTime::now();
                                let now_instant = Instant::now();
                                tab_state.scan_results.push(HostRow {
                                    ip,
                                    hostname,
                                    first_seen_at: now,
                                    last_seen_at: now,
                                    last_ping_at: Some(now_instant),
                                    last_ping_success_at: Some(now_instant),
                                });
                            }
                        }
                        ScanEvent::Done {
                            scanned,
                            alive,
                            elapsed,
                            timed_out,
                        } => {
                            let elapsed_text = format_duration(elapsed);
                            if timed_out {
                                tab_state.status = format!(
                                    "Scan timed out after {elapsed_text}: {alive} hosts up out of {scanned} checked."
                                );
                            } else {
                                tab_state.status = format!(
                                    "Scan complete: {alive} hosts up out of {scanned} in {elapsed_text}."
                                );
                            }
                            finished = true;
                        }
                    }
                }
            }

            if finished {
                tab_state.scanning = false;
                tab_state.scan_started_at = None;
                tab_state.scan_rx = None;
                tab_state.scan_hosts_total = 0;
                tab_state.scan_hosts_probed = 0;
            }
        }
    }

    fn schedule_host_repings(&mut self) {
        let now = Instant::now();
        for (tab_index, tab_state) in self.tab_states.iter_mut().enumerate() {
            if tab_state.scanning {
                continue;
            }
            let Some(tab) = self.tabs.get(tab_index) else {
                continue;
            };
            for host in &mut tab_state.scan_results {
                let due = match host.last_ping_at {
                    Some(last_ping) => now.duration_since(last_ping) >= tab.reping_period,
                    None => true,
                };
                if !due {
                    continue;
                }

                host.last_ping_at = Some(now);
                tab_state.last_pinged_host = Some(host.ip.clone());
                tab_state.waiting_for_ping_reply = true;
                let tx = self.host_ping_tx.clone();
                let ip = host.ip.clone();
                let ping_timeout = tab.ping_timeout;
                thread::spawn(move || {
                    let success = ip
                        .parse::<Ipv4Addr>()
                        .is_ok_and(|parsed_ip| ping_host(parsed_ip, ping_timeout));
                    let _ = tx.send(HostPingEvent::Result {
                        tab_index,
                        ip,
                        success,
                    });
                });
            }
        }
    }

    fn process_host_ping_events(&mut self) {
        while let Ok(evt) = self.host_ping_rx.try_recv() {
            let HostPingEvent::Result {
                tab_index,
                ip,
                success,
            } = evt;
            let Some(tab_state) = self.tab_states.get_mut(tab_index) else {
                continue;
            };
            let Some(host) = tab_state.scan_results.iter_mut().find(|row| row.ip == ip) else {
                continue;
            };
            if tab_state
                .last_pinged_host
                .as_ref()
                .is_some_and(|last_host| last_host == &ip)
            {
                tab_state.waiting_for_ping_reply = false;
                tab_state.last_ping_succeeded = Some(success);
            }
            if success {
                host.last_ping_success_at = Some(Instant::now());
                host.last_seen_at = SystemTime::now();
            }
        }
    }

    fn save_interface_states(&self) -> Result<(), Box<dyn Error>> {
        let state_dir = get_state_dir_path()?;
        fs::create_dir_all(&state_dir)?;
        for (tab, state) in self.tabs.iter().zip(self.tab_states.iter()) {
            let interface_state = InterfaceState {
                known_hosts: state
                    .scan_results
                    .iter()
                    .map(|row| KnownHost {
                        address: row.ip.clone(),
                        hostname: row.hostname.clone(),
                        first_seen_at: row.first_seen_at,
                        last_seen_at: row.last_seen_at,
                    })
                    .collect(),
            };
            let path = state_dir.join(interface_state_file_name(&tab.interface_name));
            let raw = toml::to_string_pretty(&interface_state)?;
            fs::write(path, raw)?;
        }

        Ok(())
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let available_interfaces = get_available_ipv4_interfaces()?;
    let config = load_or_create_config(&available_interfaces)?;
    let tabs: Vec<Tab> = available_interfaces
        .iter()
        .filter_map(|iface| {
            let config = config
                .interfaces
                .get(&iface.name)
                .cloned()
                .unwrap_or_default();
            if !config.enabled {
                return None;
            }
            let title = if config.label.trim().is_empty() {
                iface.name.clone()
            } else {
                config.label
            };
            Some(Tab {
                title,
                interface_name: iface.name.clone(),
                scan_timeout: config.scan_timeout,
                ping_timeout: config.ping_timeout,
                parallel_probes: config.parallel_probes.max(1),
                reping_period: config.reping_period,
            })
        })
        .collect();
    let interface_states = load_interface_states(&tabs)?;

    let oui_db = load_oui_database();
    run_tui(App::new(
        tabs,
        available_interfaces,
        interface_states,
        oui_db,
        config.scan,
    ))
}

/// Load OUI (Wireshark manuf) database for MAC vendor lookup.
/// Tries: XDG config "manuf", then /usr/share/wireshark/manuf, then generates one via `tshark -G manuf` into config dir.
fn load_oui_database() -> Option<OuiDatabase> {
    let xdg = BaseDirectories::with_prefix(APP_PREFIX).ok()?;

    if let Some(path) = xdg.find_config_file("manuf") {
        if let Ok(db) = OuiDatabase::new_from_file(path) {
            return Some(db);
        }
    }

    if let Ok(db) = OuiDatabase::new_from_file("/usr/share/wireshark/manuf") {
        return Some(db);
    }

    if let Ok(manuf_path) = xdg.place_config_file("manuf") {
        let output = Command::new("tshark").args(["-G", "manuf"]).output().ok()?;
        if output.status.success() && !output.stdout.is_empty() {
            let _ = fs::write(&manuf_path, output.stdout);
            if let Ok(db) = OuiDatabase::new_from_file(manuf_path) {
                return Some(db);
            }
        }
    }

    None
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
        interfaces: interfaces
            .iter()
            .map(|iface| {
                (
                    iface.name.clone(),
                    InterfaceConfig {
                        enabled: true,
                        label: iface.name.clone(),
                        scan_timeout: Some(Duration::from_secs(60)),
                        ping_timeout: default_ping_timeout(),
                        parallel_probes: default_parallel_probes(),
                        reping_period: Duration::from_secs(10),
                    },
                )
            })
            .collect(),
        scan: None,
    };

    let path = xdg.place_config_file(CONFIG_FILE_NAME)?;
    let raw = toml::to_string_pretty(&config)?;
    fs::write(path, raw)?;

    Ok(config)
}

fn load_interface_states(tabs: &[Tab]) -> Result<BTreeMap<String, InterfaceState>, Box<dyn Error>> {
    let mut states = BTreeMap::new();

    for tab in tabs {
        let path = get_state_dir_path()?.join(interface_state_file_name(&tab.interface_name));
        match fs::read_to_string(path) {
            Ok(raw) => {
                let state: InterfaceState = toml::from_str(&raw)?;
                states.insert(tab.interface_name.clone(), state);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(Box::new(err)),
        }
    }

    Ok(states)
}

fn get_state_dir_path() -> Result<PathBuf, Box<dyn Error>> {
    let xdg = BaseDirectories::with_prefix(APP_PREFIX)?;
    let config_path = xdg.place_config_file(CONFIG_FILE_NAME)?;
    let Some(config_dir) = config_path.parent() else {
        return Err(io::Error::other("Config path has no parent directory").into());
    };
    Ok(config_dir.join(STATE_DIR_NAME))
}

fn interface_state_file_name(interface_name: &str) -> String {
    let sanitized: String = interface_name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    format!("{sanitized}.toml")
}

/// Run `nmap -sT -p <ports> <addr>` (TCP connect scan, no root needed) with a timeout.
/// Returns stdout on success, or an error string (including on timeout).
fn run_nmap_scan(addr: &str, ports: &str, timeout: Duration) -> Result<String, String> {
    let mut child = Command::new("nmap")
        .args(["-sT", "-p", ports, addr])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    let start = Instant::now();
    let poll_interval = Duration::from_millis(100);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut out = String::new();
                if let Some(mut pipe) = child.stdout.take() {
                    let _ = io::Read::read_to_string(&mut pipe, &mut out);
                }
                let mut err = String::new();
                if let Some(mut pipe) = child.stderr.take() {
                    let _ = io::Read::read_to_string(&mut pipe, &mut err);
                }
                if status.success() {
                    return Ok(out);
                }
                return Err(format!("{}{}", out, err).trim().to_string());
            }
            Ok(None) => {}
            Err(e) => return Err(e.to_string()),
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            return Err(format!("Port scan timed out after {}", format_duration(timeout)));
        }
        thread::sleep(poll_interval);
    }
}

fn scan_subnet(
    net: Ipv4Net,
    known_hosts: &HashSet<Ipv4Addr>,
    scan_timeout: Option<Duration>,
    ping_timeout: Duration,
    parallel_probes: usize,
    tx: Sender<ScanEvent>,
) {
    let start = Instant::now();
    let mut scanned = 0usize;
    let mut alive = 0usize;
    let mut timed_out = false;
    let parallel_probes = parallel_probes.max(1);
    let hosts_to_probe: Vec<Ipv4Addr> = net
        .hosts()
        .filter(|host| !known_hosts.contains(host))
        .collect();

    for hosts_chunk in hosts_to_probe.chunks(parallel_probes) {
        if let Some(timeout) = scan_timeout
            && start.elapsed() >= timeout
        {
            timed_out = true;
            break;
        }

        let (results_tx, results_rx) = mpsc::channel();
        let mut in_flight = 0usize;
        for host in hosts_chunk.iter().copied() {
            let results_tx = results_tx.clone();
            thread::spawn(move || {
                let success = ping_host(host, ping_timeout);
                let _ = results_tx.send((host, success));
            });
            in_flight += 1;
        }
        drop(results_tx);

        for _ in 0..in_flight {
            let Ok((host, success)) = results_rx.recv() else {
                continue;
            };
            scanned += 1;
            let _ = tx.send(ScanEvent::HostPinged {
                ip: host.to_string(),
                success,
            });
            if success {
                alive += 1;
                let _ = tx.send(ScanEvent::HostUp {
                    ip: host.to_string(),
                    hostname: resolve_hostname(host),
                });
            }
        }
    }

    let _ = tx.send(ScanEvent::Done {
        scanned,
        alive,
        elapsed: start.elapsed(),
        timed_out,
    });
}

fn ping_host(ip: Ipv4Addr, timeout: Duration) -> bool {
    let mut pinger = ping::new(IpAddr::V4(ip));
    pinger.timeout(timeout);
    pinger.send().is_ok()
}

fn default_ping_timeout() -> Duration {
    Duration::from_millis(100)
}

fn default_parallel_probes() -> usize {
    1
}

fn resolve_hostname(ip: Ipv4Addr) -> String {
    match lookup_addr(&IpAddr::V4(ip)) {
        Ok(hostname) if !hostname.trim().is_empty() => hostname,
        _ => "-".to_string(),
    }
}

/// Reads the system ARP table (e.g. /proc/net/arp on Linux) and returns the MAC for the given IP, or "-" if not found.
fn get_mac_for_ip(ip: &str) -> String {
    let raw = match fs::read_to_string("/proc/net/arp") {
        Ok(s) => s,
        Err(_) => return "-".to_string(),
    };
    for line in raw.lines().skip(1) {
        let mut cols = line.split_ascii_whitespace();
        let Some(arp_ip) = cols.next() else { continue };
        let _hw_type = cols.next();
        let _flags = cols.next();
        let Some(hw_addr) = cols.next() else { continue };
        if arp_ip == ip && hw_addr != "00:00:00:00:00:00" {
            return hw_addr.to_string();
        }
    }
    "-".to_string()
}

/// Looks up manufacturer name for a MAC using the OUI database. Returns None if db not loaded or MAC not found.
fn get_manufacturer(oui_db: &Option<OuiDatabase>, mac: &str) -> Option<String> {
    let db = oui_db.as_ref()?;
    if mac == "-" {
        return None;
    }
    let entry = db.query_by_str(mac).ok().flatten()?;
    let name = entry.name_long.unwrap_or(entry.name_short);
    if name.is_empty() {
        None
    } else {
        Some(name)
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

    if let Err(err) = app.save_interface_states()
        && result.is_ok()
    {
        return Err(err);
    }

    result
}

fn run_event_loop(
    terminal: &mut Terminal<ratatui::backend::CrosstermBackend<io::Stdout>>,
    app: &mut App,
) -> Result<(), Box<dyn Error>> {
    loop {
        app.process_scan_events();
        app.process_port_scan_events();
        app.process_host_ping_events();
        app.schedule_host_repings();
        terminal.draw(|frame| draw_ui(frame, app))?;

        if event::poll(Duration::from_millis(100))? {
            match event::read()? {
                Event::Key(key) if key.kind == KeyEventKind::Press => {
                    let dialog_open = app
                        .current_tab_state()
                        .and_then(|s| s.port_scan_dialog.as_ref())
                        .is_some();
                    if dialog_open {
                        if matches!(key.code, KeyCode::Enter | KeyCode::Esc) {
                            if let Some(state) = app.current_tab_state_mut() {
                                state.port_scan_dialog = None;
                            }
                        }
                        continue;
                    }
                    let prompt_open = app
                        .current_tab_state()
                        .and_then(|s| s.port_scan_prompt.as_ref())
                        .is_some();
                    if prompt_open {
                        let mut to_scan = None;
                        if let Some(state) = app.current_tab_state_mut() {
                            if let Some(ref mut input) = state.port_scan_prompt {
                                match key.code {
                                    KeyCode::Enter => {
                                        let ports = parse_ports_from_str(input);
                                        if !ports.is_empty() {
                                            state.port_scan_prompt = None;
                                            to_scan = Some(ports);
                                        } else {
                                            state.status =
                                                "Enter at least one port (e.g. 22,80-90,443).".to_string();
                                        }
                                    }
                                    KeyCode::Esc => {
                                        state.port_scan_prompt = None;
                                    }
                                    KeyCode::Backspace => {
                                        input.pop();
                                    }
                                    KeyCode::Char(c) => {
                                        if c.is_ascii_digit() || c == ',' || c == '-' || c == ' ' {
                                            input.push(c);
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                        if let Some(ports) = to_scan {
                            app.run_port_scan_with_ports(ports);
                        }
                        continue;
                    }
                    match key.code {
                        KeyCode::Char('q') => return Ok(()),
                        KeyCode::Esc => {
                            if app.current_tab_state().and_then(|s| s.selected_host_index).is_some() {
                                app.unselect_host();
                            } else {
                                return Ok(());
                            }
                        }
                        KeyCode::Left => app.previous_tab(),
                        KeyCode::Right | KeyCode::Tab => app.next_tab(),
                        KeyCode::Enter | KeyCode::Char('s') => app.start_scan(),
                        KeyCode::Char('x') => app.clear_down_hosts(),
                        KeyCode::Char('X') => app.clear_all_hosts(),
                        KeyCode::Up => app.select_prev_host(),
                        KeyCode::Down => app.select_next_host(),
                        KeyCode::Char('p') | KeyCode::Char('P') => app.start_port_scan(),
                        _ => {}
                    }
                }
                _ => {}
            }
        }
    }
}

fn draw_ui(frame: &mut Frame, app: &mut App) {
    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Min(3),
            Constraint::Length(2),
        ])
        .split(frame.area());

    let has_selection = app
        .current_tab_state()
        .and_then(|s| s.selected_host_index)
        .is_some();

    let tab_titles: Vec<Line> = app
        .tabs
        .iter()
        .map(|tab| Line::from(tab.title.as_str()))
        .collect();
    let tabs = Tabs::new(tab_titles)
        .block(Block::default().borders(Borders::ALL).title("Interfaces"))
        .select(app.selected_tab.min(app.tabs.len().saturating_sub(1)))
        .style(Style::default().fg(Color::White))
        .highlight_style(Style::default().fg(Color::Black).bg(Color::Cyan).bold());
    frame.render_widget(tabs, layout[0]);

    let active_tab_state = app.current_tab_state();
    let active_tab = app.current_tab();
    let is_scanning = active_tab_state.is_some_and(|state| state.scanning);
    let port_scanning = active_tab_state.is_some_and(|state| state.port_scanning);
    if is_scanning {
        let (ratio, label) = if let (Some(state), Some(tab)) = (active_tab_state, active_tab) {
            if let Some(timeout) = tab.scan_timeout {
                if let Some(started_at) = state.scan_started_at {
                    let elapsed = started_at.elapsed().min(timeout);
                    let total_secs = timeout.as_secs_f64();
                    let ratio = if total_secs == 0.0 {
                        1.0
                    } else {
                        (elapsed.as_secs_f64() / total_secs).clamp(0.0, 1.0)
                    };
                    (
                        ratio,
                        format!(
                            "[ Scanning... ] {} left",
                            format_duration(timeout.saturating_sub(elapsed))
                        ),
                    )
                } else {
                    (
                        0.0,
                        format!("[ Scanning... ] {} left", format_duration(timeout)),
                    )
                }
            } else {
                let total = state.scan_hosts_total;
                let probed = state.scan_hosts_probed.min(total);
                let ratio = if total == 0 {
                    1.0
                } else {
                    (probed as f64 / total as f64).clamp(0.0, 1.0)
                };
                (
                    ratio,
                    format!("[ Scanning... ] {probed}/{total} hosts probed"),
                )
            }
        } else {
            (0.0, "[ Scanning... ]".to_string())
        };

        let gauge = Gauge::default()
            .block(Block::default().borders(Borders::ALL).title("Actions"))
            .gauge_style(Style::default().fg(Color::Yellow))
            .ratio(ratio)
            .label(label);
        frame.render_widget(gauge, layout[1]);
    } else if port_scanning {
        let (ratio, label) = if let Some(state) = active_tab_state {
            if let (Some(started_at), Some(timeout)) = (state.port_scan_started_at, state.port_scan_timeout) {
                let elapsed = started_at.elapsed().min(timeout);
                let total_secs = timeout.as_secs_f64();
                let ratio = if total_secs == 0.0 {
                    1.0
                } else {
                    (elapsed.as_secs_f64() / total_secs).clamp(0.0, 1.0)
                };
                (
                    ratio,
                    format!(
                        "[ Port scanning... ] {} left",
                        format_duration(timeout.saturating_sub(elapsed))
                    ),
                )
            } else {
                (0.0, "[ Port scanning... ]".to_string())
            }
        } else {
            (0.0, "[ Port scanning... ]".to_string())
        };
        let gauge = Gauge::default()
            .block(Block::default().borders(Borders::ALL).title("Actions"))
            .gauge_style(Style::default().fg(Color::Yellow))
            .ratio(ratio)
            .label(label);
        frame.render_widget(gauge, layout[1]);
    } else {
        let mut action_spans = vec![
            Span::raw(" s: Scan "),
            Span::raw("  "),
            Span::raw(" c: Clear down "),
            Span::raw("  "),
            Span::raw(" X: Clear all "),
        ];
        if has_selection {
            action_spans.push(Span::raw("  "));
            action_spans.push(Span::raw(" p: Port scan "));
        }
        let top_bar = Paragraph::new(Line::from(action_spans))
            .block(Block::default().borders(Borders::ALL).title("Actions"));
        frame.render_widget(top_bar, layout[1]);
    }

    let show_port_scan = has_selection
        && active_tab_state
            .is_some_and(|s| s.port_scanning || s.port_scan_result.is_some());
    let body_constraints = if show_port_scan {
        vec![
            Constraint::Length(4),
            Constraint::Length(7),
            Constraint::Length(12),
            Constraint::Min(3),
        ]
    } else if has_selection {
        vec![
            Constraint::Length(4),
            Constraint::Length(7),
            Constraint::Min(3),
        ]
    } else {
        vec![Constraint::Length(4), Constraint::Min(3)]
    };
    let body_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints(body_constraints)
        .split(layout[2]);
    let info_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(75), Constraint::Percentage(25)])
        .split(body_chunks[0]);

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
    frame.render_widget(info, info_chunks[0]);

    let ping_block = if let Some(state) = active_tab_state {
        let host = state.last_pinged_host.as_deref().unwrap_or("-");
        let style = if state.waiting_for_ping_reply {
            Style::default().fg(Color::White)
        } else if state.last_ping_succeeded.is_some_and(|ok| ok) {
            Style::default().fg(Color::Green)
        } else {
            Style::default().fg(Color::Red)
        };
        Paragraph::new(Line::from(vec![Span::styled(host, style)]))
            .block(Block::default().borders(Borders::ALL).title("Ping"))
            .wrap(Wrap { trim: true })
    } else {
        Paragraph::new("-")
            .block(Block::default().borders(Borders::ALL).title("Ping"))
            .wrap(Wrap { trim: true })
    };
    frame.render_widget(ping_block, info_chunks[1]);

    let table_chunk_index = if show_port_scan { 3 } else if has_selection { 2 } else { 1 };
    let table_area = body_chunks[table_chunk_index];

    if show_port_scan {
        let state = active_tab_state.unwrap();
        let content = if state.port_scanning {
            "Port scanning..."
        } else if let Some(ref s) = state.port_scan_result {
            s.as_str()
        } else {
            ""
        };
        let lines: Vec<Line> = content
            .lines()
            .map(|l| Line::from(l.to_string()))
            .collect::<Vec<_>>();
        let port_scan_para = Paragraph::new(if lines.is_empty() {
            Text::from("—")
        } else {
            Text::from(lines)
        })
        .block(Block::default().borders(Borders::ALL).title("Port scan"))
        .wrap(Wrap { trim: true });
        frame.render_widget(port_scan_para, body_chunks[2]);
    }

    if has_selection {
        if let (Some(state), Some(idx)) = (
            active_tab_state,
            app.current_tab_state().and_then(|s| s.selected_host_index),
        ) {
            if let Some(entry) = state.scan_results.get(idx) {
                let now_system = SystemTime::now();
                let first_seen_ago = format_duration(
                    now_system
                        .duration_since(entry.first_seen_at)
                        .unwrap_or(Duration::from_secs(0)),
                );
                let last_seen_ago = format_duration(
                    now_system
                        .duration_since(entry.last_seen_at)
                        .unwrap_or(Duration::from_secs(0)),
                );
                let mac = get_mac_for_ip(&entry.ip);
                let mac_line = match get_manufacturer(&app.oui_db, &mac) {
                    Some(manufacturer) => format!("MAC:     {}  ({})", mac, manufacturer),
                    None => format!("MAC:     {}", mac),
                };
                let lines = vec![
                    Line::from(format!("Address:  {}", entry.ip)),
                    Line::from(mac_line),
                    Line::from(format!("Hostname: {}", entry.hostname)),
                    Line::from(format!("First seen: {}", first_seen_ago)),
                    Line::from(format!("Last seen:  {}", last_seen_ago)),
                ];
                let block = Paragraph::new(lines)
                    .block(Block::default().borders(Borders::ALL).title("Selected host"))
                    .wrap(Wrap { trim: true });
                frame.render_widget(block, body_chunks[1]);
            }
        }
    }

    let now = Instant::now();
    let now_system = SystemTime::now();
    let reping_period = active_tab
        .map(|tab| tab.reping_period)
        .unwrap_or(Duration::from_secs(10));
    let host_rows: Vec<Row> = active_tab_state
        .map(|state| {
            state
                .scan_results
                .iter()
                .map(|entry| {
                    let ping_indicator = if entry
                        .last_ping_success_at
                        .is_some_and(|pinged| now.duration_since(pinged) <= (reping_period * 2))
                    {
                        Cell::from(Span::styled("●", Style::default().fg(Color::Green)))
                    } else {
                        Cell::from(Span::styled("●", Style::default().fg(Color::Red)))
                    };
                    let first_seen_ago = format_duration(
                        now_system
                            .duration_since(entry.first_seen_at)
                            .unwrap_or(Duration::from_secs(0)),
                    );
                    let last_seen_ago = format_duration(
                        now_system
                            .duration_since(entry.last_seen_at)
                            .unwrap_or(Duration::from_secs(0)),
                    );
                    Row::new(vec![
                        ping_indicator,
                        Cell::from(entry.ip.as_str()),
                        Cell::from(entry.hostname.as_str()),
                        if entry.first_seen_at > app.started_at {
                            Cell::from(Span::styled(
                                first_seen_ago,
                                Style::default().fg(Color::Green),
                            ))
                        } else {
                            Cell::from(first_seen_ago)
                        },
                        Cell::from(last_seen_ago),
                    ])
                })
                .collect()
        })
        .unwrap_or_default();
    let selected_index = app
        .current_tab_state()
        .and_then(|s| s.selected_host_index);
    let mut table_state = ratatui::widgets::TableState::default().with_selected(selected_index);
    let table = Table::new(
        host_rows,
        [
            Constraint::Length(2),
            Constraint::Length(16),
            Constraint::Min(8),
            Constraint::Length(12),
            Constraint::Length(12),
        ],
    )
    .header(Row::new(vec![
        Cell::from(""),
        Cell::from("IP"),
        Cell::from("Hostname"),
        Cell::from("First seen"),
        Cell::from("Last seen"),
    ]))
    .column_spacing(1)
    .block(Block::default().borders(Borders::ALL).title("Hosts Up"))
    .highlight_spacing(ratatui::widgets::HighlightSpacing::WhenSelected)
    .row_highlight_style(Style::default().bg(Color::DarkGray));
    frame.render_stateful_widget(table, table_area, &mut table_state);

    let footer = Paragraph::new(
        "Left/Right: tab | s: scan | c: clear down | X: clear all | Up/Down: select host | Esc: unselect/quit | q: quit",
    )
    .style(Style::default().fg(Color::DarkGray));
    frame.render_widget(footer, layout[3]);

    if let Some(input) = app
        .current_tab_state()
        .and_then(|s| s.port_scan_prompt.as_ref())
    {
        let area = frame.area();
        frame.render_widget(
            Block::default()
                .style(Style::default().bg(Color::Black))
                .borders(Borders::NONE),
            area,
        );
        let width = 56;
        let height = 5;
        let inner = Rect {
            x: area.x + (area.width.saturating_sub(width)) / 2,
            y: area.y + (area.height.saturating_sub(height)) / 2,
            width,
            height,
        };
        let prompt_line = Line::from(format!("Ports to scan: {}▌", input));
        let block = Paragraph::new(prompt_line)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" Enter ports ")
                    .border_style(Style::default().fg(Color::Cyan))
                    .style(Style::default().bg(Color::Black)),
            )
            .style(Style::default().bg(Color::Black));
        frame.render_widget(block, inner);
        let hint = Paragraph::new(Line::from(Span::styled(
            " e.g. 22,80-90,443  Enter=run  Esc=cancel ",
            Style::default().fg(Color::DarkGray),
        )))
        .style(Style::default().bg(Color::Black));
        let hint_area = Rect {
            x: inner.x,
            y: inner.y + inner.height,
            width: inner.width,
            height: 1,
        };
        frame.render_widget(hint, hint_area);
    }

    if let Some(dialog_text) = app
        .current_tab_state()
        .and_then(|s| s.port_scan_dialog.as_ref())
    {
        let area = frame.area();
        frame.render_widget(
            Block::default()
                .style(Style::default().bg(Color::Black))
                .borders(Borders::NONE),
            area,
        );
        let width = (area.width as f64 * 0.8).min(120.0) as u16;
        let height = (area.height as f64 * 0.7).min(40.0) as u16;
        let inner = Rect {
            x: area.x + (area.width.saturating_sub(width)) / 2,
            y: area.y + (area.height.saturating_sub(height)) / 2,
            width,
            height,
        };
        let lines: Vec<Line> = dialog_text
            .lines()
            .map(|l| Line::from(l.to_string()))
            .collect::<Vec<_>>();
        let content = if lines.is_empty() {
            Text::from("—")
        } else {
            Text::from(lines)
        };
        let block = Paragraph::new(content)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" Port scan results ")
                    .border_style(Style::default().fg(Color::Cyan))
                    .style(Style::default().bg(Color::Black)),
            )
            .style(Style::default().bg(Color::Black))
            .wrap(Wrap { trim: true });
        frame.render_widget(block, inner);
        let hint = Paragraph::new(Line::from(Span::styled(
            " Enter or Esc to close ",
            Style::default().fg(Color::DarkGray),
        )))
        .style(Style::default().bg(Color::Black));
        let hint_area = Rect {
            x: inner.x,
            y: inner.y + inner.height,
            width: inner.width,
            height: 1,
        };
        frame.render_widget(hint, hint_area);
    }
}

// use humantime, but only with seconds resolution
fn format_duration(duration: Duration) -> String {
    let total_seconds = duration.as_secs();
    let formatted_duration = if total_seconds > 10 * 60 {
        // For longer durations, drop second-level precision.
        Duration::from_secs((total_seconds / 60) * 60)
    } else {
        Duration::from_secs(total_seconds)
    };
    humantime::format_duration(formatted_duration).to_string()
}
