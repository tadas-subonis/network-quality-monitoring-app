use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;

use chrono::{DateTime, Duration, Local, NaiveDate, NaiveDateTime, TimeZone};
use serde::Serialize;

use crate::models::{
    HealthSnapshot, Incident, OverallStatus, Severity, SystemLogEntry, TracerouteReport,
};

#[derive(Debug, Clone)]
pub struct TimeRange {
    pub from: Option<DateTime<Local>>,
    pub to: Option<DateTime<Local>>,
}

impl TimeRange {
    pub fn contains(&self, ts: DateTime<Local>) -> bool {
        if let Some(f) = self.from {
            if ts < f {
                return false;
            }
        }
        if let Some(t) = self.to {
            if ts > t {
                return false;
            }
        }
        true
    }
}

/// Parses human-friendly timestamps:
/// - RFC3339 (`2026-12-23T15:30:00+02:00`)
/// - Local datetime (`2026-12-23 15:30`, `2026-12-23 15:30:00`, `2026-12-23T15:30:00`)
/// - Date only (`2026-12-23`; end_of_day = true gives 23:59:59)
/// - Time only today (`15:30`, `15:30:00`)
pub fn parse_timestamp_arg(input: &str, end_of_day: bool) -> Result<DateTime<Local>, String> {
    let s = input.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Ok(dt.with_timezone(&Local));
    }

    for fmt in [
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%dT%H:%M",
    ] {
        if let Ok(ndt) = NaiveDateTime::parse_from_str(s, fmt) {
            return local_from_naive(ndt);
        }
    }

    if let Ok(nd) = NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        let time = if end_of_day {
            nd.and_hms_opt(23, 59, 59)
        } else {
            nd.and_hms_opt(0, 0, 0)
        }
        .ok_or_else(|| format!("Invalid date: {s}"))?;
        return local_from_naive(time);
    }

    // Time-only today: HH:MM or HH:MM:SS
    let today = Local::now().date_naive();
    for fmt in ["%H:%M:%S", "%H:%M"] {
        if let Ok(nt) = chrono::NaiveTime::parse_from_str(s, fmt) {
            return local_from_naive(today.and_time(nt));
        }
    }

    Err(format!(
        "Could not parse timestamp '{s}'. Expected RFC3339, YYYY-MM-DD[ HH:MM[:SS]], or HH:MM."
    ))
}

/// Parses shorthand durations like `30s`, `15m`, `2h`, `7d`.
pub fn parse_duration_arg(input: &str) -> Result<Duration, String> {
    let s = input.trim().to_ascii_lowercase();
    if s.len() < 2 {
        return Err(format!("Invalid duration '{input}'. Examples: 15m, 2h, 24h, 7d."));
    }
    let (num_str, unit) = s.split_at(s.len() - 1);
    let val: i64 = num_str
        .parse()
        .map_err(|_| format!("Invalid duration number in '{input}'."))?;
    if val <= 0 {
        return Err(format!("Duration must be positive: '{input}'."));
    }
    match unit {
        "s" => Ok(Duration::seconds(val)),
        "m" => Ok(Duration::minutes(val)),
        "h" => Ok(Duration::hours(val)),
        "d" => Ok(Duration::days(val)),
        _ => Err(format!(
            "Unknown duration unit '{unit}' in '{input}'. Use s, m, h, or d."
        )),
    }
}

fn local_from_naive(ndt: NaiveDateTime) -> Result<DateTime<Local>, String> {
    Local
        .from_local_datetime(&ndt)
        .earliest()
        .or_else(|| Local.from_local_datetime(&ndt).latest())
        .ok_or_else(|| format!("Ambiguous or invalid local time: {ndt}"))
}

#[derive(Debug, Clone, Serialize)]
pub struct LatencySummary {
    pub label: String,
    pub target: String,
    pub is_gateway: bool,
    pub samples: usize,
    pub failed_samples: usize,
    pub loss_pct: f32,
    pub min_ms: Option<f32>,
    pub median_ms: Option<f32>,
    pub avg_ms: Option<f32>,
    pub p95_ms: Option<f32>,
    pub max_ms: Option<f32>,
    pub avg_jitter_ms: Option<f32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsSummary {
    pub domain: String,
    pub kind: String,
    pub samples: usize,
    pub failed: usize,
    pub fail_pct: f32,
    pub min_ms: Option<f32>,
    pub median_ms: Option<f32>,
    pub avg_ms: Option<f32>,
    pub p95_ms: Option<f32>,
    pub max_ms: Option<f32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct WifiBandSummary {
    pub band: String,
    pub samples: usize,
    pub signal_min: Option<u32>,
    pub signal_avg: Option<f32>,
    pub signal_max: Option<u32>,
    pub gw_median_ms: Option<f32>,
    pub gw_avg_ms: Option<f32>,
    pub ext_loss_samples: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct SpikeEntry {
    pub timestamp: DateTime<Local>,
    pub status: OverallStatus,
    pub gateway_ms: Option<f32>,
    pub ext_avg_ms: Option<f32>,
    pub ext_max_ms: Option<f32>,
    pub wifi_signal: Option<u32>,
    pub diagnosis: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct GapEntry {
    pub from: DateTime<Local>,
    pub to: DateTime<Local>,
    pub seconds: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct NetworkReport {
    pub generated_at: DateTime<Local>,
    pub first_sample: Option<DateTime<Local>>,
    pub last_sample: Option<DateTime<Local>>,
    pub span_minutes: f64,
    pub total_samples: usize,
    pub healthy_count: usize,
    pub degraded_count: usize,
    pub offline_count: usize,
    pub uptime_pct: f32,
    pub gaps: Vec<GapEntry>,
    pub pings: Vec<LatencySummary>,
    pub dns: Vec<DnsSummary>,
    pub wifi_bands: Vec<WifiBandSummary>,
    pub wifi_roams: usize,
    pub avg_rx_mbps: Option<f32>,
    pub max_rx_mbps: Option<f32>,
    pub avg_tx_mbps: Option<f32>,
    pub max_tx_mbps: Option<f32>,
    pub delta_errors_sum: u64,
    pub delta_discards_sum: u64,
    pub worst_spikes: Vec<SpikeEntry>,
    pub incident_count: usize,
    pub incident_counts_by_category: BTreeMap<String, usize>,
    pub recent_incidents: Vec<Incident>,
    pub system_logs_in_range: usize,
    pub traceroutes_in_range: Vec<TracerouteReport>,
}

pub fn load_jsonl<T: serde::de::DeserializeOwned>(path: &Path) -> Vec<T> {
    let Ok(file) = fs::File::open(path) else {
        return Vec::new();
    };
    let reader = BufReader::new(file);
    let mut out = Vec::new();
    for line in reader.lines().map_while(Result::ok) {
        if !line.trim().is_empty() {
            if let Ok(item) = serde_json::from_str::<T>(&line) {
                out.push(item);
            }
        }
    }
    out
}

pub fn build_report(data_dir: &Path, range: &TimeRange) -> NetworkReport {
    let all_snaps: Vec<HealthSnapshot> = load_jsonl(&data_dir.join("health-history.jsonl"));
    let snaps: Vec<HealthSnapshot> = all_snaps
        .into_iter()
        .filter(|s| range.contains(s.timestamp))
        .collect();

    let all_incs: Vec<Incident> = load_jsonl(&data_dir.join("incidents.jsonl"));
    let incs: Vec<Incident> = all_incs
        .into_iter()
        .filter(|i| range.contains(i.timestamp))
        .collect();

    let all_logs: Vec<SystemLogEntry> = load_jsonl(&data_dir.join("system-logs.jsonl"));
    let logs_count = all_logs
        .into_iter()
        .filter(|l| match parse_timestamp_arg(&l.timestamp, false) {
            Ok(ts) => range.contains(ts),
            Err(_) => true,
        })
        .count();

    let all_traces: Vec<TracerouteReport> = load_jsonl(&data_dir.join("traceroutes.jsonl"));
    let traces: Vec<TracerouteReport> = all_traces
        .into_iter()
        .filter(|t| range.contains(t.timestamp))
        .collect();

    build_report_from_slice(&snaps, &incs, logs_count, traces)
}

pub fn build_report_from_slice(
    snaps: &[HealthSnapshot],
    incs: &[Incident],
    logs_count: usize,
    traces: Vec<TracerouteReport>,
) -> NetworkReport {
    let first_sample = snaps.first().map(|s| s.timestamp);
    let last_sample = snaps.last().map(|s| s.timestamp);
    let span_minutes = match (first_sample, last_sample) {
        (Some(a), Some(b)) => ((b - a).num_milliseconds() as f64 / 60_000.0).max(0.0),
        _ => 0.0,
    };

    let healthy_count = snaps.iter().filter(|s| s.status == OverallStatus::Healthy).count();
    let degraded_count = snaps.iter().filter(|s| s.status == OverallStatus::Degraded).count();
    let offline_count = snaps.iter().filter(|s| s.status == OverallStatus::Offline).count();
    let uptime_pct = if snaps.is_empty() {
        0.0
    } else {
        ((snaps.len() - offline_count) as f32 / snaps.len() as f32) * 100.0
    };

    // Detect gaps > 25s
    let mut gaps = Vec::new();
    for pair in snaps.windows(2) {
        let secs = (pair[1].timestamp - pair[0].timestamp).num_milliseconds() as f64 / 1000.0;
        if secs > 25.0 {
            gaps.push(GapEntry {
                from: pair[0].timestamp,
                to: pair[1].timestamp,
                seconds: secs,
            });
        }
    }
    gaps.sort_by(|a, b| b.seconds.partial_cmp(&a.seconds).unwrap_or(std::cmp::Ordering::Equal));
    gaps.truncate(5);

    // Ping summaries
    let mut ping_map: BTreeMap<String, (String, bool, usize, usize, Vec<f32>, Vec<f32>)> =
        BTreeMap::new();
    for s in snaps {
        for p in &s.pings {
            let entry = ping_map
                .entry(p.target.clone())
                .or_insert_with(|| (p.label.clone(), p.is_gateway, 0, 0, Vec::new(), Vec::new()));
            entry.2 += 1;
            if p.success {
                if let Some(ms) = p.latency_ms {
                    entry.4.push(ms);
                }
                if let Some(j) = p.jitter_ms {
                    entry.5.push(j);
                }
                if p.loss_pct > 0.0 && p.sent > 0 && p.received < p.sent {
                    // Track partial burst loss separately via received/sent? Count as ok sample here
                }
            } else {
                entry.3 += 1;
            }
        }
    }
    let mut pings: Vec<LatencySummary> = ping_map
        .into_iter()
        .map(|(target, (label, is_gateway, samples, failed, mut vals, jits))| {
            let (min_ms, median_ms, avg_ms, p95_ms, max_ms) = calc_stats(&mut vals);
            let avg_jitter_ms = (!jits.is_empty())
                .then(|| jits.iter().sum::<f32>() / jits.len() as f32);
            let loss_pct = if samples == 0 {
                0.0
            } else {
                (failed as f32 / samples as f32) * 100.0
            };
            LatencySummary {
                label,
                target,
                is_gateway,
                samples,
                failed_samples: failed,
                loss_pct,
                min_ms,
                median_ms,
                avg_ms,
                p95_ms,
                max_ms,
                avg_jitter_ms,
            }
        })
        .collect();
    pings.sort_by_key(|p| (!p.is_gateway, p.target.clone()));

    // DNS summaries
    let mut dns_map: BTreeMap<(String, String), (usize, usize, Vec<f32>)> = BTreeMap::new();
    for s in snaps {
        for d in &s.dns {
            let kind = if d.uncached {
                "UDP:53".to_string()
            } else {
                "OS Cache".to_string()
            };
            let entry = dns_map
                .entry((d.domain.clone(), kind))
                .or_insert_with(|| (0, 0, Vec::new()));
            entry.0 += 1;
            if d.success {
                if let Some(ms) = d.latency_ms {
                    entry.2.push(ms);
                }
            } else {
                entry.1 += 1;
            }
        }
    }
    let dns: Vec<DnsSummary> = dns_map
        .into_iter()
        .map(|((domain, kind), (samples, failed, mut vals))| {
            let (min_ms, median_ms, avg_ms, p95_ms, max_ms) = calc_stats(&mut vals);
            let fail_pct = if samples == 0 {
                0.0
            } else {
                (failed as f32 / samples as f32) * 100.0
            };
            DnsSummary {
                domain,
                kind,
                samples,
                failed,
                fail_pct,
                min_ms,
                median_ms,
                avg_ms,
                p95_ms,
                max_ms,
            }
        })
        .collect();

    // Wi-Fi band comparison + roams
    let mut band_map: BTreeMap<String, (Vec<u32>, Vec<f32>, usize, usize)> = BTreeMap::new();
    let mut wifi_roams = 0;
    for (i, s) in snaps.iter().enumerate() {
        if i > 0 {
            let prev = &snaps[i - 1];
            if prev.wifi.connected && s.wifi.connected {
                let changed_band = prev.wifi.band != s.wifi.band;
                let changed_bssid = prev.wifi.bssid.is_some()
                    && s.wifi.bssid.is_some()
                    && prev.wifi.bssid != s.wifi.bssid;
                if changed_band || changed_bssid {
                    wifi_roams += 1;
                }
            }
        }
        let band_name = if !s.wifi.available {
            "Wired / N/A".to_string()
        } else if !s.wifi.connected {
            "Disconnected".to_string()
        } else {
            s.wifi.band.clone().unwrap_or_else(|| "Wi-Fi".to_string())
        };
        let entry = band_map
            .entry(band_name)
            .or_insert_with(|| (Vec::new(), Vec::new(), 0, 0));
        entry.2 += 1;
        if let Some(sig) = s.wifi.signal_percent {
            entry.0.push(sig);
        }
        if let Some(gw_ms) = s.gateway_ping().and_then(|p| p.latency_ms) {
            entry.1.push(gw_ms);
        }
        if s.pings.iter().any(|p| !p.is_gateway && !p.success) {
            entry.3 += 1;
        }
    }
    let wifi_bands: Vec<WifiBandSummary> = band_map
        .into_iter()
        .map(|(band, (sigs, mut gws, samples, ext_loss_samples))| {
            let signal_min = sigs.iter().copied().min();
            let signal_max = sigs.iter().copied().max();
            let signal_avg = (!sigs.is_empty())
                .then(|| sigs.iter().map(|&v| v as f32).sum::<f32>() / sigs.len() as f32);
            let (_, gw_median_ms, gw_avg_ms, _, _) = calc_stats(&mut gws);
            WifiBandSummary {
                band,
                samples,
                signal_min,
                signal_avg,
                signal_max,
                gw_median_ms,
                gw_avg_ms,
                ext_loss_samples,
            }
        })
        .collect();

    // Throughput & error deltas
    let rx_vals: Vec<f32> = snaps.iter().filter_map(|s| s.interface.rx_mbps).collect();
    let tx_vals: Vec<f32> = snaps.iter().filter_map(|s| s.interface.tx_mbps).collect();
    let avg_rx_mbps = (!rx_vals.is_empty()).then(|| rx_vals.iter().sum::<f32>() / rx_vals.len() as f32);
    let max_rx_mbps = rx_vals.iter().copied().reduce(f32::max);
    let avg_tx_mbps = (!tx_vals.is_empty()).then(|| tx_vals.iter().sum::<f32>() / tx_vals.len() as f32);
    let max_tx_mbps = tx_vals.iter().copied().reduce(f32::max);
    let delta_errors_sum: u64 = snaps.iter().map(|s| s.interface.delta_errors).sum();
    let delta_discards_sum: u64 = snaps.iter().map(|s| s.interface.delta_discards).sum();

    // Worst spikes
    let mut spikes: Vec<SpikeEntry> = snaps
        .iter()
        .filter_map(|s| {
            let ext_max = s
                .pings
                .iter()
                .filter(|p| !p.is_gateway)
                .filter_map(|p| p.latency_ms)
                .reduce(f32::max)?;
            let gw_ms = s.gateway_ping().and_then(|p| p.latency_ms);
            let diagnosis = if gw_ms.is_some_and(|g| g > 50.0 && g >= ext_max * 0.5) {
                "Local Wi-Fi / router spike".to_string()
            } else {
                "Upstream / ISP latency".to_string()
            };
            Some(SpikeEntry {
                timestamp: s.timestamp,
                status: s.status,
                gateway_ms: gw_ms,
                ext_avg_ms: s.avg_external_ping_ms(),
                ext_max_ms: Some(ext_max),
                wifi_signal: s.wifi.signal_percent,
                diagnosis,
            })
        })
        .collect();
    spikes.sort_by(|a, b| {
        b.ext_max_ms
            .unwrap_or(0.0)
            .partial_cmp(&a.ext_max_ms.unwrap_or(0.0))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    spikes.truncate(5);

    // Incidents grouped
    let mut incident_counts_by_category: BTreeMap<String, usize> = BTreeMap::new();
    for inc in incs {
        let key = format!("{} / {}", inc.severity.label(), inc.category);
        *incident_counts_by_category.entry(key).or_insert(0) += 1;
    }
    let mut recent_incidents: Vec<Incident> = incs.to_vec();
    recent_incidents.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
    recent_incidents.truncate(15);

    NetworkReport {
        generated_at: Local::now(),
        first_sample,
        last_sample,
        span_minutes,
        total_samples: snaps.len(),
        healthy_count,
        degraded_count,
        offline_count,
        uptime_pct,
        gaps,
        pings,
        dns,
        wifi_bands,
        wifi_roams,
        avg_rx_mbps,
        max_rx_mbps,
        avg_tx_mbps,
        max_tx_mbps,
        delta_errors_sum,
        delta_discards_sum,
        worst_spikes: spikes,
        incident_count: incs.len(),
        incident_counts_by_category,
        recent_incidents,
        system_logs_in_range: logs_count,
        traceroutes_in_range: traces,
    }
}

fn calc_stats(vals: &mut [f32]) -> (Option<f32>, Option<f32>, Option<f32>, Option<f32>, Option<f32>) {
    if vals.is_empty() {
        return (None, None, None, None, None);
    }
    vals.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let n = vals.len();
    let min = vals[0];
    let max = vals[n - 1];
    let avg = vals.iter().sum::<f32>() / n as f32;
    let med = vals[n / 2];
    let p95 = vals[((n as f32 * 0.95) as usize).min(n - 1)];
    (Some(min), Some(med), Some(avg), Some(p95), Some(max))
}

pub fn format_text_report(r: &NetworkReport) -> String {
    let mut out = String::new();
    out.push_str("=== NetMonitor Network Health Report ===\n");
    if r.total_samples == 0 {
        out.push_str("No snapshots found in the selected time range.\n");
        return out;
    }

    let first = r
        .first_sample
        .map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_else(|| "—".to_string());
    let last = r
        .last_sample
        .map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_else(|| "—".to_string());
    out.push_str(&format!(
        "Window:  {first} → {last} ({:.1} min, {} samples)\n",
        r.span_minutes, r.total_samples
    ));
    out.push_str(&format!(
        "Status:  Healthy {} ({:.1}%) | Degraded {} ({:.1}%) | Offline {} ({:.1}%) | Uptime {:.2}%\n",
        r.healthy_count,
        r.healthy_count as f32 / r.total_samples as f32 * 100.0,
        r.degraded_count,
        r.degraded_count as f32 / r.total_samples as f32 * 100.0,
        r.offline_count,
        r.offline_count as f32 / r.total_samples as f32 * 100.0,
        r.uptime_pct
    ));

    if !r.gaps.is_empty() {
        out.push_str("\nSampling Gaps (>25s):\n");
        for g in &r.gaps {
            out.push_str(&format!(
                "  {} → {} ({:.0}s)\n",
                g.from.format("%H:%M:%S"),
                g.to.format("%H:%M:%S"),
                g.seconds
            ));
        }
    }

    out.push_str("\nPing Latency & Loss:\n");
    out.push_str(&format!(
        "  {:<12} {:<15} {:>5} {:>6} {:>7} {:>7} {:>7} {:>7} {:>7} {:>7}\n",
        "Label", "Target", "N", "Loss%", "Min", "Med", "Avg", "P95", "Max", "Jit"
    ));
    for p in &r.pings {
        out.push_str(&format!(
            "  {:<12} {:<15} {:>5} {:>5.1}% {:>7} {:>7} {:>7} {:>7} {:>7} {:>7}\n",
            p.label,
            p.target,
            p.samples,
            p.loss_pct,
            fmt_ms(p.min_ms),
            fmt_ms(p.median_ms),
            fmt_ms(p.avg_ms),
            fmt_ms(p.p95_ms),
            fmt_ms(p.max_ms),
            fmt_ms(p.avg_jitter_ms),
        ));
    }

    if !r.dns.is_empty() {
        out.push_str("\nDNS Resolution:\n");
        out.push_str(&format!(
            "  {:<28} {:<9} {:>5} {:>6} {:>7} {:>7} {:>7} {:>7}\n",
            "Domain", "Mode", "N", "Fail%", "Min", "Med", "Avg", "P95"
        ));
        for d in &r.dns {
            out.push_str(&format!(
                "  {:<28} {:<9} {:>5} {:>5.1}% {:>7} {:>7} {:>7} {:>7}\n",
                d.domain,
                d.kind,
                d.samples,
                d.fail_pct,
                fmt_ms(d.min_ms),
                fmt_ms(d.median_ms),
                fmt_ms(d.avg_ms),
                fmt_ms(d.p95_ms),
            ));
        }
    }

    out.push_str(&format!("\nWi-Fi Bands (roams detected: {}):\n", r.wifi_roams));
    for b in &r.wifi_bands {
        out.push_str(&format!(
            "  {:<14} n={:<4} sig={}/{}/{}%  GW med={} avg={}  loss_samples={}\n",
            b.band,
            b.samples,
            b.signal_min.map(|v| v.to_string()).unwrap_or_else(|| "—".into()),
            b.signal_avg.map(|v| format!("{v:.0}")).unwrap_or_else(|| "—".into()),
            b.signal_max.map(|v| v.to_string()).unwrap_or_else(|| "—".into()),
            fmt_ms(b.gw_median_ms),
            fmt_ms(b.gw_avg_ms),
            b.ext_loss_samples
        ));
    }

    out.push_str(&format!(
        "\nInterface Errors/Drops: +{} errors, +{} discards\n",
        r.delta_errors_sum, r.delta_discards_sum
    ));
    if let (Some(rx_a), Some(rx_m), Some(tx_a), Some(tx_m)) =
        (r.avg_rx_mbps, r.max_rx_mbps, r.avg_tx_mbps, r.max_tx_mbps)
    {
        out.push_str(&format!(
            "Throughput (64-bit NIC): RX avg {rx_a:.1} / peak {rx_m:.1} Mbps | TX avg {tx_a:.1} / peak {tx_m:.1} Mbps\n"
        ));
    }

    if !r.worst_spikes.is_empty() {
        out.push_str("\nWorst Latency Spikes:\n");
        for sp in &r.worst_spikes {
            out.push_str(&format!(
                "  [{}] GW={} ExtAvg={} ExtMax={} Wi-Fi={}%  → {}\n",
                sp.timestamp.format("%m-%d %H:%M:%S"),
                fmt_ms(sp.gateway_ms),
                fmt_ms(sp.ext_avg_ms),
                fmt_ms(sp.ext_max_ms),
                sp.wifi_signal.map(|v| v.to_string()).unwrap_or_else(|| "—".into()),
                sp.diagnosis
            ));
        }
    }

    out.push_str(&format!(
        "\nIncidents: {} total (Event Logs in range: {}, Traceroutes: {})\n",
        r.incident_count,
        r.system_logs_in_range,
        r.traceroutes_in_range.len()
    ));
    for (cat, count) in &r.incident_counts_by_category {
        out.push_str(&format!("  {:>3}x  {cat}\n", count));
    }
    if !r.recent_incidents.is_empty() {
        out.push_str("\nMost Recent Incidents:\n");
        for inc in r.recent_incidents.iter().take(8) {
            let sev = match inc.severity {
                Severity::Critical => "CRIT",
                Severity::Warning => "WARN",
                Severity::Info => "INFO",
            };
            out.push_str(&format!(
                "  [{}] {} ({}) {}\n",
                inc.timestamp.format("%m-%d %H:%M:%S"),
                sev,
                inc.category,
                inc.summary
            ));
        }
    }

    out
}

fn fmt_ms(v: Option<f32>) -> String {
    v.map(|x| format!("{x:.1}"))
        .unwrap_or_else(|| "—".to_string())
}

/// Exports probe snapshots within `range` as RFC-4180 CSV (ideal for Excel or ISP tickets).
pub fn format_csv_report(data_dir: &Path, range: &TimeRange) -> String {
    let mut out = String::from(
        "timestamp,status,gateway_ms,ext_avg_ms,jitter_ms,ext_loss_pct,dns_avg_ms,dns_failed,http_avg_ms,http_failed,wifi_signal_pct,rx_mbps,tx_mbps,delta_errors,delta_discards,notes\n",
    );
    let path = data_dir.join("health-history.jsonl");
    let Ok(file) = fs::File::open(path) else {
        return out;
    };
    let reader = BufReader::new(file);
    for line in reader.lines().map_while(Result::ok) {
        let Ok(s) = serde_json::from_str::<HealthSnapshot>(&line) else {
            continue;
        };
        if !range.contains(s.timestamp) {
            continue;
        }
        out.push_str(&format_snapshot_csv_row(&s));
    }
    out
}

pub fn format_snapshot_csv_row(s: &HealthSnapshot) -> String {
    let opt = |v: Option<f32>| v.map(|x| format!("{x:.2}")).unwrap_or_default();
    let gw = opt(s.gateway_ping().and_then(|p| p.latency_ms));
    let ext = opt(s.avg_external_ping_ms());
    let jit = opt(s.avg_external_jitter_ms());
    let dns = opt(s.avg_uncached_dns_ms().or_else(|| s.avg_dns_ms()));
    let http = opt(s.avg_http_ms());
    let sig = s
        .wifi
        .signal_percent
        .map(|v| v.to_string())
        .unwrap_or_default();
    let rx = opt(s.interface.rx_mbps);
    let tx = opt(s.interface.tx_mbps);
    let notes = s.notes.join("; ").replace('"', "\"\"");
    format!(
        "{},{},{},{},{},{:.1},{},{},{},{},{},{},{},{},{},\"{}\"\n",
        s.timestamp.to_rfc3339(),
        s.status.label(),
        gw,
        ext,
        jit,
        s.external_loss_pct(),
        dns,
        s.dns_failed_count(),
        http,
        s.http_failed_count(),
        sig,
        rx,
        tx,
        s.interface.delta_errors,
        s.interface.delta_discards,
        notes,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{HttpResult, InterfaceStats, WifiInfo};

    #[test]
    fn parses_durations() {
        assert_eq!(parse_duration_arg("15m").unwrap(), Duration::minutes(15));
        assert_eq!(parse_duration_arg("2h").unwrap(), Duration::hours(2));
        assert_eq!(parse_duration_arg("7d").unwrap(), Duration::days(7));
        assert!(parse_duration_arg("0m").is_err());
        assert!(parse_duration_arg("5x").is_err());
    }

    #[test]
    fn parses_flexible_timestamps() {
        assert!(parse_timestamp_arg("2026-12-23", false).is_ok());
        assert!(parse_timestamp_arg("2026-12-23 15:30", false).is_ok());
        assert!(parse_timestamp_arg("2026-12-23T15:30:45", false).is_ok());
        assert!(parse_timestamp_arg("15:30", false).is_ok());
        assert!(parse_timestamp_arg("2026-12-23T15:30:00+02:00", false).is_ok());
    }

    #[test]
    fn formats_snapshot_csv_row_with_http_and_escaped_notes() {
        let snap = HealthSnapshot {
            timestamp: Local::now(),
            status: OverallStatus::Healthy,
            pings: vec![],
            dns: vec![],
            http: vec![HttpResult {
                label: "Cloudflare HTTP".to_string(),
                url: "http://cp.cloudflare.com/generate_204".to_string(),
                status_code: Some(204),
                latency_ms: Some(18.5),
                success: true,
                error: None,
            }],
            wifi: WifiInfo::default(),
            interface: InterfaceStats::default(),
            notes: vec!["note with \"quotes\"".to_string()],
        };
        let row = format_snapshot_csv_row(&snap);
        assert!(row.contains(",Healthy,"));
        assert!(row.contains(",18.50,0,"));
        assert!(row.contains("\"note with \"\"quotes\"\"\""));
    }
}
