mod chart;
mod theme;

use network_health_monitor::{models, monitor, store};

use std::time::Duration;

use chrono::{DateTime, Local};
use iced::widget::{
    button, canvas, column, container, pick_list, row, scrollable, text, Space,
};
use iced::{alignment, Border, Color, Element, Length, Subscription, Task, Theme};

use crate::chart::{
    compute_health_score, HealthGauge, LatencyBar, LatencyChart, Sparkline, UptimeStrip,
    COLOR_CF, COLOR_GOOGLE, COLOR_GW, COLOR_QUAD9,
};
use network_health_monitor::models::{
    HealthSnapshot, Incident, IncidentFilter, OverallStatus, Severity, SystemLogEntry, Tab,
    TracerouteReport,
};
use crate::theme::{
    accent_btn_style, ghost_btn_style, pill_style, rail_card_style, seg_tab_style, surface_style,
    tile_style, AMBER, BG_ELEVATED, BG_SURFACE, BG_VOID, BORDER_HAIRLINE, CORAL, CYAN, EMERALD,
    MONO, TEXT_ICE, TEXT_MIST, TEXT_SOFT,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IntervalOpt {
    Sec5,
    Sec10,
    Sec30,
    Sec60,
}

impl IntervalOpt {
    const ALL: [IntervalOpt; 4] = [
        IntervalOpt::Sec5,
        IntervalOpt::Sec10,
        IntervalOpt::Sec30,
        IntervalOpt::Sec60,
    ];

    fn duration(self) -> Duration {
        match self {
            IntervalOpt::Sec5 => Duration::from_secs(5),
            IntervalOpt::Sec10 => Duration::from_secs(10),
            IntervalOpt::Sec30 => Duration::from_secs(30),
            IntervalOpt::Sec60 => Duration::from_secs(60),
        }
    }
}

impl std::fmt::Display for IntervalOpt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IntervalOpt::Sec5 => write!(f, "5s"),
            IntervalOpt::Sec10 => write!(f, "10s"),
            IntervalOpt::Sec30 => write!(f, "30s"),
            IntervalOpt::Sec60 => write!(f, "60s"),
        }
    }
}

#[derive(Debug, Clone)]
enum Message {
    Tick,
    ProbeNow,
    ProbeFinished(HealthSnapshot),
    RefreshLogs,
    LogsLoaded(Vec<SystemLogEntry>),
    RunTraceroute,
    TracerouteFinished(TracerouteReport),
    TogglePause,
    IntervalChanged(IntervalOpt),
    TabSelected(Tab),
    IncidentFilterSelected(IncidentFilter),
    OpenDataFolder,
}

struct App {
    snapshots: Vec<HealthSnapshot>,
    incidents: Vec<Incident>,
    system_logs: Vec<SystemLogEntry>,
    traceroutes: Vec<TracerouteReport>,
    offline_since: Option<DateTime<Local>>,
    last_traceroute_at: Option<DateTime<Local>>,
    active_tab: Tab,
    incident_filter: IncidentFilter,
    interval: IntervalOpt,
    paused: bool,
    probing: bool,
    loading_logs: bool,
    tracing: bool,
}

impl App {
    fn new() -> (Self, Task<Message>) {
        let snapshots = store::load_recent_history(store::MAX_IN_MEMORY_SNAPSHOTS);
        let incidents = store::load_recent_incidents(store::MAX_IN_MEMORY_INCIDENTS);
        let system_logs = store::load_recent_logs(store::MAX_IN_MEMORY_LOGS);
        let traceroutes = store::load_recent_traceroutes(store::MAX_IN_MEMORY_TRACES);
        let prev_iface = snapshots.last().map(|s| s.interface.clone());
        let prev_ts = snapshots.last().map(|s| s.timestamp);

        let app = Self {
            snapshots,
            incidents,
            system_logs,
            traceroutes,
            offline_since: None,
            last_traceroute_at: None,
            active_tab: Tab::Overview,
            incident_filter: IncidentFilter::All,
            interval: IntervalOpt::Sec10,
            paused: false,
            probing: true,
            loading_logs: true,
            tracing: false,
        };

        let init_tasks = Task::batch([
            Task::perform(
                monitor::run_probe(prev_iface, prev_ts),
                Message::ProbeFinished,
            ),
            Task::perform(monitor::fetch_system_logs(), Message::LogsLoaded),
        ]);

        (app, init_tasks)
    }

    fn title(&self) -> String {
        "NetPulse — Network Telemetry".to_string()
    }

    fn theme(&self) -> Theme {
        Theme::TokyoNight
    }

    fn subscription(&self) -> Subscription<Message> {
        if self.paused {
            Subscription::none()
        } else {
            iced::time::every(self.interval.duration()).map(|_| Message::Tick)
        }
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Tick | Message::ProbeNow => {
                if self.probing {
                    return Task::none();
                }
                self.probing = true;
                let prev_iface = self.snapshots.last().map(|s| s.interface.clone());
                let prev_ts = self.snapshots.last().map(|s| s.timestamp);
                Task::perform(
                    monitor::run_probe(prev_iface, prev_ts),
                    Message::ProbeFinished,
                )
            }
            Message::ProbeFinished(snap) => {
                self.probing = false;
                let prev = self.snapshots.last();
                let new_incidents =
                    store::detect_incidents(prev, &snap, &mut self.offline_since);

                let has_notable_incident = new_incidents
                    .iter()
                    .any(|i| matches!(i.severity, Severity::Critical | Severity::Warning));
                let severe_loss =
                    snap.status == OverallStatus::Offline || snap.external_loss_pct() >= 50.0;

                store::append_snapshot(&snap);
                for inc in &new_incidents {
                    store::append_incident(inc);
                }

                for inc in new_incidents.into_iter().rev() {
                    self.incidents.insert(0, inc);
                }
                self.incidents.truncate(store::MAX_IN_MEMORY_INCIDENTS);

                self.snapshots.push(snap);
                if self.snapshots.len() > store::MAX_IN_MEMORY_SNAPSHOTS {
                    let overflow = self.snapshots.len() - store::MAX_IN_MEMORY_SNAPSHOTS;
                    self.snapshots.drain(0..overflow);
                }

                let mut tasks = Vec::new();
                if has_notable_incident && !self.loading_logs {
                    self.loading_logs = true;
                    tasks.push(Task::perform(
                        monitor::fetch_system_logs(),
                        Message::LogsLoaded,
                    ));
                }

                let trace_cooldown_ok = self
                    .last_traceroute_at
                    .map(|t| (Local::now() - t).num_seconds() >= 60)
                    .unwrap_or(true);
                if severe_loss && !self.tracing && trace_cooldown_ok {
                    self.tracing = true;
                    self.last_traceroute_at = Some(Local::now());
                    tasks.push(Task::perform(
                        monitor::run_traceroute(
                            "1.1.1.1".to_string(),
                            "Auto-captured during outage / severe loss".to_string(),
                        ),
                        Message::TracerouteFinished,
                    ));
                }

                if tasks.is_empty() {
                    Task::none()
                } else {
                    Task::batch(tasks)
                }
            }
            Message::RefreshLogs => {
                if self.loading_logs {
                    return Task::none();
                }
                self.loading_logs = true;
                Task::perform(monitor::fetch_system_logs(), Message::LogsLoaded)
            }
            Message::LogsLoaded(logs) => {
                self.loading_logs = false;
                store::merge_and_save_logs(&mut self.system_logs, logs);
                Task::none()
            }
            Message::RunTraceroute => {
                if self.tracing {
                    return Task::none();
                }
                self.tracing = true;
                self.last_traceroute_at = Some(Local::now());
                Task::perform(
                    monitor::run_traceroute(
                        "1.1.1.1".to_string(),
                        "Manual diagnostic trace".to_string(),
                    ),
                    Message::TracerouteFinished,
                )
            }
            Message::TracerouteFinished(report) => {
                self.tracing = false;
                store::append_traceroute(&report);
                self.traceroutes.insert(0, report);
                self.traceroutes.truncate(store::MAX_IN_MEMORY_TRACES);
                Task::none()
            }
            Message::TogglePause => {
                self.paused = !self.paused;
                Task::none()
            }
            Message::IntervalChanged(opt) => {
                self.interval = opt;
                Task::none()
            }
            Message::TabSelected(tab) => {
                self.active_tab = tab;
                Task::none()
            }
            Message::IncidentFilterSelected(filter) => {
                self.incident_filter = filter;
                Task::none()
            }
            Message::OpenDataFolder => {
                store::open_data_folder();
                Task::none()
            }
        }
    }

    fn view(&self) -> Element<'_, Message> {
        let header = self.view_header();
        let tabs = self.view_tabs();

        let body = match self.active_tab {
            Tab::Overview => self.view_overview(),
            Tab::Incidents => self.view_incidents(),
            Tab::SystemLogs => self.view_system_logs(),
            Tab::History => self.view_history(),
        };

        let root = column![header, tabs, body]
            .spacing(14)
            .padding([18, 22])
            .width(Length::Fill)
            .height(Length::Fill);

        container(root)
            .width(Length::Fill)
            .height(Length::Fill)
            .style(|_| container::Style {
                background: Some(BG_VOID.into()),
                ..Default::default()
            })
            .into()
    }

    fn view_header(&self) -> Element<'_, Message> {
        let latest_status = self.snapshots.last().map(|s| s.status);
        let (status_text, status_color) = if self.paused {
            ("PAUSED", TEXT_MIST)
        } else {
            match latest_status {
                Some(OverallStatus::Healthy) => ("ONLINE", EMERALD),
                Some(OverallStatus::Degraded) => ("DEGRADED", AMBER),
                Some(OverallStatus::Offline) => ("OFFLINE", CORAL),
                None => ("INIT", CYAN),
            }
        };

        let dot = container(Space::new().width(7).height(7)).style(move |_| container::Style {
            background: Some(status_color.into()),
            border: Border {
                radius: 999.0.into(),
                ..Default::default()
            },
            ..Default::default()
        });

        let status_pill = container(
            row![dot, text(status_text).size(10).font(MONO).color(status_color)]
                .spacing(6)
                .align_y(alignment::Vertical::Center),
        )
        .padding([4, 10])
        .style(pill_style(status_color));

        let subtitle = if let Some(last) = self.snapshots.last() {
            format!(
                "LAST PROBE {}  ·  {} SAMPLES  ·  {}",
                last.timestamp.format("%H:%M:%S"),
                self.snapshots.len(),
                if self.probing { "SWEEPING…" } else { "READY" }
            )
        } else {
            "INITIALIZING LINK TELEMETRY…".to_string()
        };

        let title_col = column![
            row![
                text("NetPulse").size(22).color(TEXT_ICE),
                status_pill,
            ]
            .spacing(12)
            .align_y(alignment::Vertical::Center),
            text(subtitle).size(10).font(MONO).color(TEXT_MIST),
        ]
        .spacing(3);

        let interval_picker = pick_list(
            &IntervalOpt::ALL[..],
            Some(self.interval),
            Message::IntervalChanged,
        )
        .padding([6, 10])
        .text_size(12);

        let check_btn = button(
            text(if self.probing { "Checking…" } else { "Check Now" })
                .size(12),
        )
        .padding([7, 14])
        .style(accent_btn_style)
        .on_press_maybe((!self.probing).then_some(Message::ProbeNow));

        let pause_btn = button(text(if self.paused { "Resume" } else { "Pause" }).size(12))
            .padding([7, 14])
            .style(ghost_btn_style(self.paused))
            .on_press(Message::TogglePause);

        let data_btn = button(text("Logs Dir").size(12))
            .padding([7, 14])
            .style(ghost_btn_style(false))
            .on_press(Message::OpenDataFolder);

        row![
            title_col,
            Space::new().width(Length::Fill),
            text("INTERVAL").size(10).font(MONO).color(TEXT_MIST),
            interval_picker,
            check_btn,
            pause_btn,
            data_btn,
        ]
        .spacing(10)
        .align_y(alignment::Vertical::Center)
        .into()
    }

    fn view_tabs(&self) -> Element<'_, Message> {
        let tabs = [
            (Tab::Overview, "Overview".to_string()),
            (Tab::Incidents, format!("Incidents  {}", self.incidents.len())),
            (Tab::SystemLogs, format!("Event Logs  {}", self.system_logs.len())),
            (Tab::History, "Raw Stream".to_string()),
        ];

        let mut bar = row![].spacing(4);
        for (tab, label) in tabs {
            let active = self.active_tab == tab;
            bar = bar.push(
                button(text(label).size(12))
                    .padding([6, 14])
                    .style(seg_tab_style(active))
                    .on_press(Message::TabSelected(tab)),
            );
        }

        let seg_wrap = container(bar)
            .padding(4)
            .style(|_| container::Style {
                background: Some(BG_SURFACE.into()),
                border: Border {
                    color: BORDER_HAIRLINE,
                    width: 1.0,
                    radius: 10.0.into(),
                },
                ..Default::default()
            });

        let right_hint = if let Some(last) = self.snapshots.last() {
            let gw = last
                .gateway_ping()
                .map(|p| format!("GW {}", p.target))
                .unwrap_or_else(|| "GW —".to_string());
            let ssid = last
                .wifi
                .ssid
                .clone()
                .unwrap_or_else(|| if last.wifi.available { "Wi-Fi".to_string() } else { "Wired".to_string() });
            format!("{ssid}  ·  {gw}")
        } else {
            String::new()
        };

        row![
            seg_wrap,
            Space::new().width(Length::Fill),
            text(right_hint).size(11).font(MONO).color(TEXT_MIST),
        ]
        .align_y(alignment::Vertical::Center)
        .into()
    }

    fn view_overview(&self) -> Element<'_, Message> {
        let latest = self.snapshots.last();
        let score = compute_health_score(latest);
        let status_label = if self.paused {
            "PAUSED".to_string()
        } else {
            latest
                .map(|s| s.status.label().to_string())
                .unwrap_or_else(|| "SYNCING".to_string())
        };

        // Recent sparkline series (last 32 samples)
        let spark_slice: &[HealthSnapshot] = if self.snapshots.len() > 32 {
            &self.snapshots[self.snapshots.len() - 32..]
        } else {
            &self.snapshots
        };
        let ping_series: Vec<Option<f32>> = spark_slice
            .iter()
            .map(|s| s.avg_external_ping_ms())
            .collect();
        let dns_series: Vec<Option<f32>> = spark_slice.iter().map(|s| s.avg_dns_ms()).collect();
        let wifi_series: Vec<Option<f32>> = spark_slice
            .iter()
            .map(|s| s.wifi.signal_percent.map(|v| v as f32))
            .collect();
        let err_series: Vec<Option<f32>> = spark_slice
            .iter()
            .map(|s| Some((s.interface.delta_errors + s.interface.delta_discards) as f32))
            .collect();

        // Tile 1: External Ping
        let (ping_val, ping_sub, ping_col) = if let Some(s) = latest {
            match s.avg_external_ping_ms() {
                Some(ms) => {
                    let loss = s.external_loss_pct();
                    let jitter_txt = s
                        .avg_external_jitter_ms()
                        .map(|j| format!(" · j {j:.1}"))
                        .unwrap_or_default();
                    let col = if loss > 0.0 || ms > 150.0 { AMBER } else { CYAN };
                    (
                        format!("{ms:.1} ms"),
                        format!(
                            "Loss {loss:.0}%{jitter_txt} · GW {}",
                            fmt_opt_ms(s.gateway_ping().and_then(|p| p.latency_ms))
                        ),
                        col,
                    )
                }
                None => ("TIMEOUT".to_string(), "100% external packet loss".to_string(), CORAL),
            }
        } else {
            ("—".to_string(), "Awaiting probe".to_string(), TEXT_MIST)
        };

        // Tile 2: DNS
        let (dns_val, dns_sub, dns_col) = if let Some(s) = latest {
            let failed = s.dns_failed_count();
            let display_ms = s.avg_uncached_dns_ms().or_else(|| s.avg_dns_ms());
            let mode = if s.avg_uncached_dns_ms().is_some() {
                "direct UDP"
            } else {
                "OS cache"
            };
            match display_ms {
                Some(ms) => (
                    format!("{ms:.0} ms"),
                    format!("{mode} · {} ok, {failed} fail", s.dns.len() - failed),
                    if failed > 0 || ms > 250.0 { AMBER } else { EMERALD },
                ),
                None => ("FAILED".to_string(), format!("{failed} lookups failed"), CORAL),
            }
        } else {
            ("—".to_string(), "Checking resolvers".to_string(), TEXT_MIST)
        };

        // Tile 3: Wi-Fi
        let (wifi_val, wifi_sub, wifi_col) = if let Some(s) = latest {
            if s.wifi.connected {
                let sig = s.wifi.signal_percent.unwrap_or(0);
                let col = if sig >= 70 {
                    EMERALD
                } else if sig >= 45 {
                    AMBER
                } else {
                    CORAL
                };
                let band = s.wifi.band.as_deref().unwrap_or("");
                let ch = s
                    .wifi
                    .channel
                    .as_ref()
                    .map(|c| format!("ch {c}"))
                    .unwrap_or_default();
                let bssid_short = s
                    .wifi
                    .bssid
                    .as_deref()
                    .and_then(|b| b.get(b.len().saturating_sub(5)..))
                    .map(|tail| format!(" · AP:{tail}"))
                    .unwrap_or_default();
                (format!("{sig}%"), format!("{band} {ch}{bssid_short}"), col)
            } else if s.wifi.available {
                ("DOWN".to_string(), s.wifi.state.clone(), CORAL)
            } else {
                ("WIRED".to_string(), "No wireless interface".to_string(), TEXT_MIST)
            }
        } else {
            ("—".to_string(), "Inspecting adapter".to_string(), TEXT_MIST)
        };

        // Tile 4: Throughput + Packet errors/discards (64-bit per-adapter)
        let (pkt_val, pkt_sub, pkt_col) = if let Some(s) = latest {
            let delta = s.interface.delta_discards + s.interface.delta_errors;
            let val = match (s.interface.rx_mbps, s.interface.tx_mbps) {
                (Some(rx), Some(tx)) => format!("↓{rx:.1} ↑{tx:.1}"),
                _ => {
                    if delta > 0 {
                        format!("+{delta} err")
                    } else {
                        "0 err".to_string()
                    }
                }
            };
            let adapter = s
                .interface
                .adapter_name
                .as_deref()
                .unwrap_or(if s.interface.is_64bit { "NIC" } else { "netstat" });
            (
                val,
                format!("Mbps · {adapter} · +{delta} drops/err"),
                if delta > 0 { AMBER } else { EMERALD },
            )
        } else {
            ("—".to_string(), "Reading adapter stats".to_string(), TEXT_MIST)
        };

        // Left: Radial Health Score Gauge
        let gauge_card = container(
            canvas(HealthGauge {
                score,
                has_data: latest.is_some(),
                label: status_label,
                paused: self.paused,
            })
            .width(178)
            .height(178),
        )
        .padding(10)
        .center_x(Length::Fixed(206.0))
        .center_y(Length::Fixed(206.0))
        .style(surface_style);

        // Right: 2x2 Sparkline Metric Deck
        let deck_row1 = row![
            spark_tile("AVG PING", ping_val, ping_sub, ping_col, ping_series, 40.0),
            spark_tile("DNS LOOKUP", dns_val, dns_sub, dns_col, dns_series, 60.0),
        ]
        .spacing(12);
        let deck_row2 = row![
            spark_tile("WI-FI SIGNAL", wifi_val, wifi_sub, wifi_col, wifi_series, 100.0),
            spark_tile("THROUGHPUT", pkt_val, pkt_sub, pkt_col, err_series, 5.0),
        ]
        .spacing(12);

        let hero = row![
            gauge_card,
            column![deck_row1, deck_row2]
                .spacing(12)
                .width(Length::Fill),
        ]
        .spacing(12)
        .align_y(alignment::Vertical::Center);

        // Uptime Timeline Strip
        let uptime_pct = if self.snapshots.is_empty() {
            "—".to_string()
        } else {
            let up = self
                .snapshots
                .iter()
                .filter(|s| s.status != OverallStatus::Offline)
                .count();
            format!("{:.1}%", (up as f32 / self.snapshots.len() as f32) * 100.0)
        };

        let strip_card = container(
            column![
                row![
                    text("AVAILABILITY TIMELINE").size(10).font(MONO).color(TEXT_MIST),
                    Space::new().width(Length::Fill),
                    text(format!("UPTIME {uptime_pct}"))
                        .size(10)
                        .font(MONO)
                        .color(EMERALD),
                ],
                canvas(UptimeStrip {
                    snapshots: &self.snapshots,
                    slots: 72,
                })
                .width(Length::Fill)
                .height(14),
            ]
            .spacing(8),
        )
        .width(Length::Fill)
        .padding([11, 14])
        .style(surface_style);

        // Active anomaly banner
        let mut content = column![hero].spacing(12);
        if let Some(last) = latest {
            if !last.notes.is_empty() {
                let banner_col = if last.status == OverallStatus::Offline {
                    CORAL
                } else {
                    AMBER
                };
                let banner = container(
                    row![
                        text("●").size(12).color(banner_col),
                        text(last.notes.join("   ·   "))
                            .size(12)
                            .color(banner_col),
                    ]
                    .spacing(8)
                    .align_y(alignment::Vertical::Center),
                )
                .width(Length::Fill)
                .padding([9, 14])
                .style(rail_card_style(banner_col));
                content = content.push(banner);
            }
        }

        // Main Interactive Latency Chart
        let legend = row![
            text("LATENCY SPECTRUM (MS)").size(10).font(MONO).color(TEXT_MIST),
            Space::new().width(Length::Fill),
            legend_item("Gateway", COLOR_GW),
            legend_item("1.1.1.1", COLOR_CF),
            legend_item("8.8.8.8", COLOR_GOOGLE),
            legend_item("9.9.9.9", COLOR_QUAD9),
            legend_item("Offline", CORAL),
        ]
        .spacing(14)
        .align_y(alignment::Vertical::Center);

        let chart_card = container(
            column![
                legend,
                canvas(LatencyChart {
                    snapshots: &self.snapshots,
                })
                .width(Length::Fill)
                .height(226),
            ]
            .spacing(10),
        )
        .width(Length::Fill)
        .padding(14)
        .style(surface_style);

        let targets_card = self.view_targets_table();

        content = content.push(strip_card).push(chart_card).push(targets_card);
        scrollable(content).height(Length::Fill).into()
    }

    fn view_targets_table(&self) -> Element<'_, Message> {
        let mut max_ms: f32 = 40.0;
        if let Some(latest) = self.snapshots.last() {
            for p in &latest.pings {
                if let Some(ms) = p.latency_ms {
                    max_ms = max_ms.max(ms);
                }
            }
            for d in &latest.dns {
                if let Some(ms) = d.latency_ms {
                    max_ms = max_ms.max(ms);
                }
            }
        }

        let header = row![
            text("ENDPOINT").size(10).font(MONO).color(TEXT_MIST).width(Length::FillPortion(3)),
            text("TYPE").size(10).font(MONO).color(TEXT_MIST).width(Length::FillPortion(1)),
            text("PROFILE").size(10).font(MONO).color(TEXT_MIST).width(Length::FillPortion(2)),
            text("LATEST").size(10).font(MONO).color(TEXT_MIST).width(Length::FillPortion(1)),
            text("JITTER").size(10).font(MONO).color(TEXT_MIST).width(Length::FillPortion(1)),
            text("LOSS").size(10).font(MONO).color(TEXT_MIST).width(Length::FillPortion(1)),
            text("STATUS").size(10).font(MONO).color(TEXT_MIST).width(Length::FillPortion(2)),
        ]
        .spacing(10);

        let mut rows = column![
            text("TARGETS & RESOLVERS").size(10).font(MONO).color(TEXT_MIST),
            header,
        ]
        .spacing(9);

        if let Some(latest) = self.snapshots.last() {
            for p in &latest.pings {
                let hist: Vec<Option<f32>> = self
                    .snapshots
                    .iter()
                    .filter_map(|s| s.pings.iter().find(|x| x.target == p.target))
                    .map(|x| x.latency_ms)
                    .collect();
                let (_avg_str, loss_str) = summarize_series(&hist);
                let burst_loss = if p.sent > 0 {
                    format!("{:.0}%", p.loss_pct)
                } else {
                    loss_str
                };
                let jitter_str = p
                    .jitter_ms
                    .map(|j| format!("{j:.1} ms"))
                    .unwrap_or_else(|| "—".to_string());
                let bar_col = match p.target.as_str() {
                    "1.1.1.1" => COLOR_CF,
                    "8.8.8.8" => COLOR_GOOGLE,
                    "9.9.9.9" => COLOR_QUAD9,
                    _ => COLOR_GW,
                };
                let (st_label, st_col) = if p.success && p.loss_pct == 0.0 {
                    ("OK", EMERALD)
                } else if p.success {
                    (p.error.as_deref().unwrap_or("Partial"), AMBER)
                } else {
                    (p.error.as_deref().unwrap_or("Timeout"), CORAL)
                };

                rows = rows.push(
                    container(
                        row![
                            text(format!("{}  {}", p.label, p.target)).size(12).font(MONO).color(TEXT_ICE).width(Length::FillPortion(3)),
                            text(if p.is_gateway { "GW" } else { "ICMP×3" }).size(10).font(MONO).color(TEXT_MIST).width(Length::FillPortion(1)),
                            canvas(LatencyBar {
                                value: p.latency_ms,
                                max_val: max_ms * 1.15,
                                color: if p.success { bar_col } else { CORAL },
                            })
                            .width(Length::FillPortion(2))
                            .height(14),
                            text(fmt_opt_ms(p.latency_ms)).size(12).font(MONO).color(st_col).width(Length::FillPortion(1)),
                            text(jitter_str).size(12).font(MONO).color(TEXT_SOFT).width(Length::FillPortion(1)),
                            text(burst_loss).size(12).font(MONO).color(if p.loss_pct > 0.0 { AMBER } else { TEXT_MIST }).width(Length::FillPortion(1)),
                            text(st_label).size(11).font(MONO).color(st_col).width(Length::FillPortion(2)),
                        ]
                        .spacing(10)
                        .align_y(alignment::Vertical::Center),
                    )
                    .padding([6, 10])
                    .style(tile_style),
                );
            }

            for d in &latest.dns {
                let hist: Vec<Option<f32>> = self
                    .snapshots
                    .iter()
                    .filter_map(|s| s.dns.iter().find(|x| x.domain == d.domain))
                    .map(|x| x.latency_ms)
                    .collect();
                let (_avg_str, loss_str) = summarize_series(&hist);
                let kind = if d.uncached { "UDP:53" } else { "OS DNS" };
                let (st_label, st_col) = if d.success {
                    (d.resolved_ip.as_deref().unwrap_or("Resolved"), EMERALD)
                } else {
                    ("DNS FAIL", CORAL)
                };

                rows = rows.push(
                    container(
                        row![
                            text(&d.domain).size(12).font(MONO).color(TEXT_ICE).width(Length::FillPortion(3)),
                            text(kind).size(10).font(MONO).color(if d.uncached { CYAN } else { TEXT_MIST }).width(Length::FillPortion(1)),
                            canvas(LatencyBar {
                                value: d.latency_ms,
                                max_val: max_ms * 1.15,
                                color: if d.success { if d.uncached { CYAN } else { EMERALD } } else { CORAL },
                            })
                            .width(Length::FillPortion(2))
                            .height(14),
                            text(fmt_opt_ms(d.latency_ms)).size(12).font(MONO).color(st_col).width(Length::FillPortion(1)),
                            text("—").size(12).font(MONO).color(TEXT_MIST).width(Length::FillPortion(1)),
                            text(loss_str).size(12).font(MONO).color(TEXT_MIST).width(Length::FillPortion(1)),
                            text(st_label).size(11).font(MONO).color(st_col).width(Length::FillPortion(2)),
                        ]
                        .spacing(10)
                        .align_y(alignment::Vertical::Center),
                    )
                    .padding([6, 10])
                    .style(tile_style),
                );
            }
        } else {
            rows = rows.push(text("Collecting initial target metrics…").size(12).color(TEXT_MIST));
        }

        container(rows)
            .width(Length::Fill)
            .padding(14)
            .style(surface_style)
            .into()
    }

    fn view_incidents(&self) -> Element<'_, Message> {
        let filters = row![
            filter_btn("All", IncidentFilter::All, self.incident_filter),
            filter_btn("Critical", IncidentFilter::Critical, self.incident_filter),
            filter_btn("Warnings", IncidentFilter::Warnings, self.incident_filter),
            Space::new().width(Length::Fill),
            text("PERSISTED → data/incidents.jsonl")
                .size(10)
                .font(MONO)
                .color(TEXT_MIST),
        ]
        .spacing(6)
        .align_y(alignment::Vertical::Center);

        let filtered: Vec<&Incident> = self
            .incidents
            .iter()
            .filter(|inc| match self.incident_filter {
                IncidentFilter::All => true,
                IncidentFilter::Critical => inc.severity == Severity::Critical,
                IncidentFilter::Warnings => {
                    inc.severity == Severity::Warning || inc.severity == Severity::Critical
                }
            })
            .collect();

        let mut list = column![].spacing(8);
        if filtered.is_empty() {
            list = list.push(
                container(
                    column![
                        text("ALL CLEAR").size(12).font(MONO).color(EMERALD),
                        text("No anomalies recorded. Disconnects, latency spikes, packet loss, DNS failures, and Wi-Fi drops will appear here with root-cause hints.")
                            .size(12)
                            .color(TEXT_MIST),
                    ]
                    .spacing(6),
                )
                .width(Length::Fill)
                .padding(18)
                .style(surface_style),
            );
        } else {
            for inc in filtered {
                let col = match inc.severity {
                    Severity::Critical => CORAL,
                    Severity::Warning => AMBER,
                    Severity::Info => CYAN,
                };
                let rail = container(Space::new().width(3).height(Length::Fill)).style(move |_| {
                    container::Style {
                        background: Some(col.into()),
                        border: Border {
                            radius: 2.0.into(),
                            ..Default::default()
                        },
                        ..Default::default()
                    }
                });
                let body = column![
                    row![
                        container(text(inc.severity.label()).size(10).font(MONO).color(col))
                            .padding([2, 8])
                            .style(pill_style(col)),
                        text(&inc.category).size(11).font(MONO).color(TEXT_SOFT),
                        Space::new().width(Length::Fill),
                        text(inc.timestamp.format("%Y-%m-%d %H:%M:%S").to_string())
                            .size(11)
                            .font(MONO)
                            .color(TEXT_MIST),
                    ]
                    .spacing(8)
                    .align_y(alignment::Vertical::Center),
                    text(&inc.summary).size(13).color(TEXT_ICE),
                    text(&inc.hint).size(12).color(TEXT_MIST),
                ]
                .spacing(5)
                .width(Length::Fill);

                list = list.push(
                    container(row![rail, body].spacing(12))
                        .width(Length::Fill)
                        .padding(12)
                        .style(rail_card_style(col)),
                );
            }
        }

        column![filters, scrollable(list).height(Length::Fill)]
            .spacing(10)
            .height(Length::Fill)
            .into()
    }

    fn view_system_logs(&self) -> Element<'_, Message> {
        let top = row![
            text("PERSISTED EVENT LOGS (data/system-logs.jsonl)  ·  TRACEROUTES (data/traceroutes.jsonl)")
                .size(10)
                .font(MONO)
                .color(TEXT_MIST),
            Space::new().width(Length::Fill),
            button(
                text(if self.tracing { "Tracing…" } else { "Run Traceroute" }).size(12),
            )
            .padding([6, 14])
            .style(accent_btn_style)
            .on_press_maybe((!self.tracing).then_some(Message::RunTraceroute)),
            button(
                text(if self.loading_logs { "Querying…" } else { "Refresh Logs" }).size(12),
            )
            .padding([6, 14])
            .style(ghost_btn_style(false))
            .on_press_maybe((!self.loading_logs).then_some(Message::RefreshLogs)),
        ]
        .spacing(8)
        .align_y(alignment::Vertical::Center);

        let mut list = column![].spacing(8);

        if !self.traceroutes.is_empty() {
            list = list.push(
                text("RECENT TRACEROUTE DIAGNOSTICS")
                    .size(10)
                    .font(MONO)
                    .color(CYAN),
            );
            for tr in self.traceroutes.iter().take(5) {
                let mut hop_col = column![
                    row![
                        text(format!("TRACE → {}", tr.target))
                            .size(11)
                            .font(MONO)
                            .color(CYAN),
                        text(&tr.reason).size(11).color(TEXT_SOFT),
                        Space::new().width(Length::Fill),
                        text(tr.timestamp.format("%Y-%m-%d %H:%M:%S").to_string())
                            .size(11)
                            .font(MONO)
                            .color(TEXT_MIST),
                    ]
                    .spacing(10),
                ]
                .spacing(3);
                for hop in &tr.hops {
                    hop_col = hop_col.push(text(hop).size(11).font(MONO).color(TEXT_ICE));
                }
                list = list.push(
                    container(hop_col)
                        .width(Length::Fill)
                        .padding(12)
                        .style(rail_card_style(CYAN)),
                );
            }
            list = list.push(
                text("WINDOWS NETWORK EVENTS")
                    .size(10)
                    .font(MONO)
                    .color(TEXT_MIST),
            );
        }

        if self.system_logs.is_empty() {
            list = list.push(
                container(
                    text(if self.loading_logs {
                        "Querying Windows Event Log…"
                    } else {
                        "No recent network warnings, errors, or WLAN events found."
                    })
                    .size(12)
                    .color(TEXT_MIST),
                )
                .width(Length::Fill)
                .padding(18)
                .style(surface_style),
            );
        } else {
            for entry in &self.system_logs {
                let lvl_col = if entry.level.eq_ignore_ascii_case("error")
                    || entry.level.eq_ignore_ascii_case("critical")
                {
                    CORAL
                } else if entry.level.eq_ignore_ascii_case("warning") {
                    AMBER
                } else {
                    CYAN
                };
                list = list.push(
                    container(
                        column![
                            row![
                                container(text(&entry.level).size(10).font(MONO).color(lvl_col))
                                    .padding([2, 8])
                                    .style(pill_style(lvl_col)),
                                text(format!("ID {}", entry.event_id)).size(11).font(MONO).color(TEXT_MIST),
                                text(&entry.source).size(11).font(MONO).color(TEXT_SOFT),
                                Space::new().width(Length::Fill),
                                text(&entry.timestamp).size(11).font(MONO).color(TEXT_MIST),
                            ]
                            .spacing(10)
                            .align_y(alignment::Vertical::Center),
                            text(&entry.message).size(12).color(TEXT_ICE),
                        ]
                        .spacing(5),
                    )
                    .width(Length::Fill)
                    .padding(12)
                    .style(surface_style),
                );
            }
        }

        column![top, scrollable(list).height(Length::Fill)]
            .spacing(10)
            .height(Length::Fill)
            .into()
    }

    fn view_history(&self) -> Element<'_, Message> {
        let header = row![
            text("TIME").size(10).font(MONO).color(TEXT_MIST).width(Length::FillPortion(2)),
            text("STATE").size(10).font(MONO).color(TEXT_MIST).width(Length::FillPortion(1)),
            text("GW").size(10).font(MONO).color(TEXT_MIST).width(Length::FillPortion(1)),
            text("EXT AVG").size(10).font(MONO).color(TEXT_MIST).width(Length::FillPortion(1)),
            text("DNS").size(10).font(MONO).color(TEXT_MIST).width(Length::FillPortion(1)),
            text("WI-FI").size(10).font(MONO).color(TEXT_MIST).width(Length::FillPortion(1)),
            text("Δ ERR").size(10).font(MONO).color(TEXT_MIST).width(Length::FillPortion(1)),
            text("NOTES").size(10).font(MONO).color(TEXT_MIST).width(Length::FillPortion(3)),
        ]
        .spacing(8);

        let mut list = column![].spacing(5);
        for snap in self.snapshots.iter().rev().take(120) {
            let st_col = match snap.status {
                OverallStatus::Healthy => EMERALD,
                OverallStatus::Degraded => AMBER,
                OverallStatus::Offline => CORAL,
            };
            let wifi_str = snap
                .wifi
                .signal_percent
                .map(|s| format!("{s}%"))
                .unwrap_or_else(|| "—".to_string());
            let delta = snap.interface.delta_errors + snap.interface.delta_discards;
            let notes = if snap.notes.is_empty() {
                "—".to_string()
            } else {
                snap.notes.join("; ")
            };

            list = list.push(
                container(
                    row![
                        text(snap.timestamp.format("%m-%d %H:%M:%S").to_string()).size(11).font(MONO).color(TEXT_SOFT).width(Length::FillPortion(2)),
                        text(snap.status.label()).size(11).font(MONO).color(st_col).width(Length::FillPortion(1)),
                        text(fmt_opt_ms(snap.gateway_ping().and_then(|p| p.latency_ms))).size(11).font(MONO).color(TEXT_ICE).width(Length::FillPortion(1)),
                        text(fmt_opt_ms(snap.avg_external_ping_ms())).size(11).font(MONO).color(TEXT_ICE).width(Length::FillPortion(1)),
                        text(fmt_opt_ms(snap.avg_dns_ms())).size(11).font(MONO).color(TEXT_ICE).width(Length::FillPortion(1)),
                        text(wifi_str).size(11).font(MONO).color(TEXT_ICE).width(Length::FillPortion(1)),
                        text(format!("+{delta}")).size(11).font(MONO).color(if delta > 0 { AMBER } else { TEXT_MIST }).width(Length::FillPortion(1)),
                        text(notes).size(11).color(TEXT_MIST).width(Length::FillPortion(3)),
                    ]
                    .spacing(8)
                    .align_y(alignment::Vertical::Center),
                )
                .padding([7, 12])
                .style(surface_style),
            );
        }

        column![
            row![
                text("RAW PROBE STREAM (NEWEST FIRST)").size(10).font(MONO).color(TEXT_MIST),
                Space::new().width(Length::Fill),
                text("PERSISTED → data/health-history.jsonl").size(10).font(MONO).color(TEXT_MIST),
            ],
            container(header).padding([2, 12]),
            scrollable(list).height(Length::Fill),
        ]
        .spacing(8)
        .height(Length::Fill)
        .into()
    }
}

fn spark_tile<'a>(
    label: &'a str,
    value: String,
    subtitle: String,
    accent: Color,
    series: Vec<Option<f32>>,
    max_floor: f32,
) -> Element<'a, Message> {
    container(
        row![
            column![
                text(label).size(10).font(MONO).color(TEXT_MIST),
                text(value).size(22).font(MONO).color(accent),
                text(subtitle).size(11).color(TEXT_MIST),
            ]
            .spacing(4)
            .width(Length::FillPortion(3)),
            container(
                canvas(Sparkline {
                    values: series,
                    color: accent,
                    max_floor,
                })
                .width(Length::Fill)
                .height(48),
            )
            .width(Length::FillPortion(2))
            .align_y(alignment::Vertical::Center),
        ]
        .spacing(10)
        .align_y(alignment::Vertical::Center),
    )
    .width(Length::FillPortion(1))
    .height(Length::Fixed(97.0))
    .padding([12, 16])
    .style(surface_style)
    .into()
}

fn legend_item<'a>(label: &'a str, color: Color) -> Element<'a, Message> {
    let swatch = container(Space::new().width(10).height(3)).style(move |_| container::Style {
        background: Some(color.into()),
        border: Border {
            radius: 2.0.into(),
            ..Default::default()
        },
        ..Default::default()
    });
    row![swatch, text(label).size(10).font(MONO).color(TEXT_MIST)]
        .spacing(5)
        .align_y(alignment::Vertical::Center)
        .into()
}

fn filter_btn<'a>(
    label: &'a str,
    filter: IncidentFilter,
    current: IncidentFilter,
) -> Element<'a, Message> {
    let active = filter == current;
    button(text(label).size(11).font(MONO))
        .padding([5, 12])
        .style(move |_, _| button::Style {
            background: Some(
                if active { BG_ELEVATED } else { BG_SURFACE }.into(),
            ),
            text_color: if active { CYAN } else { TEXT_MIST },
            border: Border {
                color: if active {
                    Color { a: 0.55, ..CYAN }
                } else {
                    BORDER_HAIRLINE
                },
                width: 1.0,
                radius: 7.0.into(),
            },
            ..Default::default()
        })
        .on_press(Message::IncidentFilterSelected(filter))
        .into()
}

fn fmt_opt_ms(val: Option<f32>) -> String {
    match val {
        Some(ms) if ms < 1.0 => "<1 ms".to_string(),
        Some(ms) => format!("{ms:.1} ms"),
        None => "—".to_string(),
    }
}

fn summarize_series(samples: &[Option<f32>]) -> (String, String) {
    if samples.is_empty() {
        return ("—".to_string(), "—".to_string());
    }
    let ok: Vec<f32> = samples.iter().filter_map(|x| *x).collect();
    let loss = ((samples.len() - ok.len()) as f32 / samples.len() as f32) * 100.0;
    let avg = if ok.is_empty() {
        "—".to_string()
    } else {
        format!("{:.1} ms", ok.iter().sum::<f32>() / ok.len() as f32)
    };
    (avg, format!("{loss:.0}%"))
}

fn load_app_icon() -> Option<iced::window::Icon> {
    let rgba = include_bytes!("../assets/icon-64.rgba");
    iced::window::icon::from_rgba(rgba.to_vec(), 64, 64).ok()
}

pub fn main() -> iced::Result {
    iced::application(App::new, App::update, App::view)
        .title(App::title)
        .theme(App::theme)
        .subscription(App::subscription)
        .window(iced::window::Settings {
            size: (1140.0, 780.0).into(),
            icon: load_app_icon(),
            ..Default::default()
        })
        .run()
}
