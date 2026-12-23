use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;

use chrono::{DateTime, Local};

use crate::models::{
    HealthSnapshot, Incident, OverallStatus, Severity, SystemLogEntry, TracerouteReport,
};

pub const MAX_IN_MEMORY_SNAPSHOTS: usize = 360;
pub const MAX_IN_MEMORY_INCIDENTS: usize = 250;
pub const MAX_IN_MEMORY_LOGS: usize = 150;
pub const MAX_IN_MEMORY_TRACES: usize = 40;

pub fn data_dir() -> PathBuf {
    let dir = PathBuf::from("data");
    let _ = fs::create_dir_all(&dir);
    dir
}

pub fn history_path() -> PathBuf {
    data_dir().join("health-history.jsonl")
}

pub fn incidents_path() -> PathBuf {
    data_dir().join("incidents.jsonl")
}

pub fn system_logs_path() -> PathBuf {
    data_dir().join("system-logs.jsonl")
}

pub fn traceroutes_path() -> PathBuf {
    data_dir().join("traceroutes.jsonl")
}

pub fn load_recent_history(limit: usize) -> Vec<HealthSnapshot> {
    let path = history_path();
    let Ok(file) = fs::File::open(path) else {
        return Vec::new();
    };
    let reader = BufReader::new(file);
    let mut items = Vec::new();
    for line in reader.lines().map_while(Result::ok) {
        if let Ok(snap) = serde_json::from_str::<HealthSnapshot>(&line) {
            items.push(snap);
        }
    }
    if items.len() > limit {
        items.split_off(items.len() - limit)
    } else {
        items
    }
}

pub fn load_recent_incidents(limit: usize) -> Vec<Incident> {
    let path = incidents_path();
    let Ok(file) = fs::File::open(path) else {
        return Vec::new();
    };
    let reader = BufReader::new(file);
    let mut items = Vec::new();
    for line in reader.lines().map_while(Result::ok) {
        if let Ok(inc) = serde_json::from_str::<Incident>(&line) {
            items.push(inc);
        }
    }
    items.reverse(); // newest first
    items.truncate(limit);
    items
}

pub fn load_recent_logs(limit: usize) -> Vec<SystemLogEntry> {
    let path = system_logs_path();
    let Ok(file) = fs::File::open(path) else {
        return Vec::new();
    };
    let reader = BufReader::new(file);
    let mut items = Vec::new();
    for line in reader.lines().map_while(Result::ok) {
        if let Ok(entry) = serde_json::from_str::<SystemLogEntry>(&line) {
            items.push(entry);
        }
    }
    items.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
    items.truncate(limit);
    items
}

pub fn merge_and_save_logs(
    existing: &mut Vec<SystemLogEntry>,
    incoming: Vec<SystemLogEntry>,
) -> usize {
    let mut seen: HashSet<(String, String, String, String)> = existing
        .iter()
        .map(|e| {
            (
                e.timestamp.clone(),
                e.source.clone(),
                e.event_id.clone(),
                e.message.clone(),
            )
        })
        .collect();

    let mut added = 0;
    if let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(system_logs_path())
    {
        for entry in incoming {
            let key = (
                entry.timestamp.clone(),
                entry.source.clone(),
                entry.event_id.clone(),
                entry.message.clone(),
            );
            if seen.insert(key) {
                if let Ok(json) = serde_json::to_string(&entry) {
                    let _ = writeln!(file, "{json}");
                }
                existing.push(entry);
                added += 1;
            }
        }
    }

    existing.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
    existing.truncate(MAX_IN_MEMORY_LOGS);
    added
}

pub fn load_recent_traceroutes(limit: usize) -> Vec<TracerouteReport> {
    let path = traceroutes_path();
    let Ok(file) = fs::File::open(path) else {
        return Vec::new();
    };
    let reader = BufReader::new(file);
    let mut items = Vec::new();
    for line in reader.lines().map_while(Result::ok) {
        if let Ok(rep) = serde_json::from_str::<TracerouteReport>(&line) {
            items.push(rep);
        }
    }
    items.reverse();
    items.truncate(limit);
    items
}

pub fn append_snapshot(snap: &HealthSnapshot) {
    if let Ok(json) = serde_json::to_string(snap) {
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(history_path())
        {
            let _ = writeln!(file, "{json}");
        }
    }
}

pub fn append_incident(incident: &Incident) {
    if let Ok(json) = serde_json::to_string(incident) {
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(incidents_path())
        {
            let _ = writeln!(file, "{json}");
        }
    }
}

pub fn append_traceroute(report: &TracerouteReport) {
    if let Ok(json) = serde_json::to_string(report) {
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(traceroutes_path())
        {
            let _ = writeln!(file, "{json}");
        }
    }
}

pub fn detect_incidents(
    prev: Option<&HealthSnapshot>,
    curr: &HealthSnapshot,
    offline_since: &mut Option<DateTime<Local>>,
) -> Vec<Incident> {
    let mut out = Vec::new();
    let gw_ok = curr.gateway_ping().map(|p| p.success);
    let prev_status = prev.map(|p| p.status);

    // Offline / Recovery transitions
    if curr.status == OverallStatus::Offline {
        if offline_since.is_none() {
            *offline_since = Some(curr.timestamp);
            let hint = match gw_ok {
                Some(false) => {
                    "Your local gateway didn't respond. Check Wi-Fi connection, router power, or AP stability."
                }
                Some(true) => {
                    "Your router responded, so Wi-Fi/LAN looks fine — the outage is likely your ISP or modem."
                }
                None => "All external targets timed out. Check router and ISP status.",
            };
            out.push(Incident {
                timestamp: curr.timestamp,
                severity: Severity::Critical,
                category: "Disconnect".to_string(),
                summary: "Internet connection lost (all external pings failed)".to_string(),
                hint: hint.to_string(),
            });
        }
    } else if let Some(started) = offline_since.take() {
        let secs = (curr.timestamp - started).num_seconds().max(0);
        out.push(Incident {
            timestamp: curr.timestamp,
            severity: Severity::Info,
            category: "Recovery".to_string(),
            summary: format!("Connection restored after {secs}s"),
            hint: "External pings are responding again.".to_string(),
        });
    } else if prev_status == Some(OverallStatus::Offline) {
        out.push(Incident {
            timestamp: curr.timestamp,
            severity: Severity::Info,
            category: "Recovery".to_string(),
            summary: "Connection restored".to_string(),
            hint: "External pings are responding again.".to_string(),
        });
    }

    // Partial packet loss (burst-aware)
    if curr.status != OverallStatus::Offline {
        let loss_targets: Vec<String> = curr
            .pings
            .iter()
            .filter(|p| !p.is_gateway && (p.loss_pct > 0.0 || !p.success))
            .map(|p| {
                if p.sent > 0 {
                    format!("{} ({:.0}%)", p.target, p.loss_pct)
                } else {
                    p.target.clone()
                }
            })
            .collect();
        if !loss_targets.is_empty() {
            out.push(Incident {
                timestamp: curr.timestamp,
                severity: Severity::Warning,
                category: "Packet Loss".to_string(),
                summary: format!("Packet loss to {}", loss_targets.join(", ")),
                hint: "Repeated loss across a 3-ping burst points to Wi-Fi contention, bufferbloat, or upstream congestion.".to_string(),
            });
        }

        // Gateway failure while external works
        if gw_ok == Some(false) {
            out.push(Incident {
                timestamp: curr.timestamp,
                severity: Severity::Warning,
                category: "Gateway".to_string(),
                summary: "Default gateway did not respond to ping".to_string(),
                hint: "Check local Wi-Fi stability or router responsiveness.".to_string(),
            });
        }

        // High latency spike
        if let Some(avg) = curr.avg_external_ping_ms() {
            if avg > 150.0 {
                let gw_note = curr
                    .gateway_ping()
                    .and_then(|p| p.latency_ms)
                    .map(|g| format!(" (GW {g:.0} ms)"))
                    .unwrap_or_default();
                let hint = if curr
                    .gateway_ping()
                    .and_then(|p| p.latency_ms)
                    .is_some_and(|g| g > 100.0)
                {
                    "Gateway latency spiked simultaneously — likely local Wi-Fi airtime/bufferbloat, not your ISP."
                } else {
                    "Gateway stayed fast while external latency spiked — likely ISP routing or upstream congestion."
                };
                out.push(Incident {
                    timestamp: curr.timestamp,
                    severity: Severity::Warning,
                    category: "Latency".to_string(),
                    summary: format!("High average latency: {avg:.0} ms{gw_note}"),
                    hint: hint.to_string(),
                });
            }
        }

        // High jitter spike
        if let Some(jitter) = curr.avg_external_jitter_ms() {
            if jitter > 50.0 {
                out.push(Incident {
                    timestamp: curr.timestamp,
                    severity: Severity::Warning,
                    category: "Jitter".to_string(),
                    summary: format!("High burst jitter: {jitter:.1} ms"),
                    hint: "Large variance inside a 3-ping burst causes choppy calls/games even when average ping looks okay.".to_string(),
                });
            }
        }
    }

    // DNS issues
    let failed_dns: Vec<&str> = curr
        .dns
        .iter()
        .filter(|d| !d.success)
        .map(|d| d.domain.as_str())
        .collect();
    if !failed_dns.is_empty() && curr.status != OverallStatus::Offline {
        out.push(Incident {
            timestamp: curr.timestamp,
            severity: Severity::Warning,
            category: "DNS".to_string(),
            summary: format!("DNS lookup failed for {}", failed_dns.join(", ")),
            hint: "ICMP pings succeeded but DNS failed — check your upstream resolver (1.1.1.1 or router DNS).".to_string(),
        });
    } else if let Some(dns_ms) = curr.avg_uncached_dns_ms() {
        if dns_ms > 250.0 {
            out.push(Incident {
                timestamp: curr.timestamp,
                severity: Severity::Warning,
                category: "DNS".to_string(),
                summary: format!("Slow uncached DNS lookup: {dns_ms:.0} ms"),
                hint: "Direct UDP port-53 lookup was slow — upstream DNS may be congested.".to_string(),
            });
        }
    }

    // Wi-Fi disconnect, band switch, BSSID roam, signal drop
    if let Some(p) = prev {
        if p.wifi.connected && !curr.wifi.connected && curr.wifi.available {
            out.push(Incident {
                timestamp: curr.timestamp,
                severity: Severity::Critical,
                category: "Wi-Fi".to_string(),
                summary: "Wi-Fi adapter disconnected".to_string(),
                hint: "Check Windows WLAN-AutoConfig logs in the Event Logs tab for disconnect reason codes.".to_string(),
            });
        } else if p.wifi.connected && curr.wifi.connected {
            if p.wifi.ssid != curr.wifi.ssid {
                out.push(Incident {
                    timestamp: curr.timestamp,
                    severity: Severity::Info,
                    category: "Wi-Fi".to_string(),
                    summary: format!(
                        "Wi-Fi network changed: {} → {}",
                        p.wifi.ssid.as_deref().unwrap_or("?"),
                        curr.wifi.ssid.as_deref().unwrap_or("?")
                    ),
                    hint: "Network roaming occurred.".to_string(),
                });
            } else if p.wifi.bssid.is_some()
                && curr.wifi.bssid.is_some()
                && p.wifi.bssid != curr.wifi.bssid
            {
                out.push(Incident {
                    timestamp: curr.timestamp,
                    severity: Severity::Info,
                    category: "Wi-Fi Roam".to_string(),
                    summary: format!(
                        "AP/band roam: {} ({}) → {} ({})",
                        p.wifi.band.as_deref().unwrap_or("?"),
                        p.wifi.bssid.as_deref().unwrap_or("?"),
                        curr.wifi.band.as_deref().unwrap_or("?"),
                        curr.wifi.bssid.as_deref().unwrap_or("?")
                    ),
                    hint: "Switched access point radio/band on the same SSID (check Event Logs for roam trigger).".to_string(),
                });
            }

            if let (Some(ps), Some(cs)) = (p.wifi.signal_percent, curr.wifi.signal_percent) {
                if cs < 50 && ps >= 50 {
                    out.push(Incident {
                        timestamp: curr.timestamp,
                        severity: Severity::Warning,
                        category: "Wi-Fi".to_string(),
                        summary: format!("Wi-Fi signal dropped to {cs}% (was {ps}%)"),
                        hint: "Weak signal increases retries, jitter, and sudden disconnects.".to_string(),
                    });
                }
            }
        }
    }

    // Interface packet discards / errors delta
    if curr.interface.delta_errors > 0 || curr.interface.delta_discards > 0 {
        out.push(Incident {
            timestamp: curr.timestamp,
            severity: Severity::Warning,
            category: "Packets".to_string(),
            summary: format!(
                "Interface recorded +{} errors, +{} discards",
                curr.interface.delta_errors, curr.interface.delta_discards
            ),
            hint: "Hardware/driver packet drops can signal bad cables, Wi-Fi interference, or NIC driver resets.".to_string(),
        });
    }

    out
}

pub fn open_data_folder() {
    let dir = data_dir();
    let _ = std::process::Command::new("explorer").arg(dir).spawn();
}
