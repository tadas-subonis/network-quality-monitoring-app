use std::env;
use std::path::PathBuf;
use std::process;
use std::time::Duration;

use chrono::{DateTime, Local};
use netmonitor::models::{HealthSnapshot, OverallStatus, Severity};
use netmonitor::monitor;
use netmonitor::report::{
    build_report, format_csv_report, format_text_report, parse_duration_arg, parse_timestamp_arg,
    TimeRange,
};
use netmonitor::speedtest;
use netmonitor::store;

#[tokio::main]
async fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        return;
    }

    let cmd = args[0].as_str();
    let rest = &args[1..];

    let result = match cmd {
        "monitor" => cmd_monitor(rest).await,
        "report" => cmd_report(rest),
        "probe" => cmd_probe(rest).await,
        "serve" => cmd_serve(rest).await,
        "speedtest" => cmd_speedtest(rest).await,
        "help" | "--help" | "-h" => {
            print_usage();
            Ok(())
        }
        other => Err(format!("Unknown command '{other}'. Run `netmonitor-cli help` for usage.")),
    };

    if let Err(err) = result {
        eprintln!("Error: {err}");
        process::exit(1);
    }
}

fn print_usage() {
    println!(
        "\
NetMonitor CLI — Network Health Collector & Report Generator

USAGE:
    netmonitor-cli <COMMAND> [OPTIONS]

COMMANDS:
    monitor    Continuously probe network health and persist JSONL logs
    report     Analyze collected data over a specific time range
    probe      Run a single diagnostic snapshot (ICMP, DNS, HTTP, optional IPv6)
    serve      Start a TCP speedtest server (inspired by netbeat)
    speedtest  Benchmark ping, download, and upload Mbps against a server
    help       Show this help message

MONITOR OPTIONS:
    --interval <secs>   Seconds between probes (default: 10)
    --count <n>         Stop after N probes (default: run forever)
    --quiet             Only print status changes and incidents
    --no-logs           Skip Windows Event Log sync

REPORT OPTIONS:
    --from <ts>         Start time (RFC3339, YYYY-MM-DD[ HH:MM[:SS]], or HH:MM)
    --to <ts>           End time   (RFC3339, YYYY-MM-DD[ HH:MM[:SS]], or HH:MM)
    --last <dur>        Relative range ending now (e.g. 15m, 2h, 24h, 7d)
    --format <fmt>      Output format: text, json, or csv (default: text)
    --json              Shorthand for --format json
    --csv               Shorthand for --format csv
    --data-dir <path>   Data directory (default: data)

PROBE OPTIONS:
    --save              Append snapshot and any incidents to data/
    --json              Print full snapshot as JSON
    --ipv6              Also run a dual-stack IPv6 burst ping check

SERVE OPTIONS:
    --bind <addr>       Listen address (default: 0.0.0.0:9876)

SPEEDTEST OPTIONS:
    <host:port>         Target server address (e.g. 192.168.1.10:9876)
    --duration <secs>   Duration per download/upload phase (default: 3)
    --json              Print result as JSON

EXAMPLES:
    netmonitor-cli monitor --interval 10
    netmonitor-cli monitor --interval 5 --count 6 --quiet
    netmonitor-cli probe --ipv6 --json
    netmonitor-cli report --last 2h --csv > network.csv
    netmonitor-cli report --from \"16:15\" --to \"16:55\"
    netmonitor-cli serve --bind 0.0.0.0:9876
    netmonitor-cli speedtest 127.0.0.1:9876 --duration 3 --json
"
    );
}

async fn cmd_monitor(args: &[String]) -> Result<(), String> {
    let mut interval_secs: u64 = 10;
    let mut count: Option<u64> = None;
    let mut quiet = false;
    let mut fetch_logs = true;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--interval" => {
                i += 1;
                let v = args.get(i).ok_or("--interval requires a value")?;
                interval_secs = v.parse::<u64>().map_err(|_| format!("Invalid interval '{v}'"))?;
                if interval_secs == 0 {
                    return Err("--interval must be at least 1 second".to_string());
                }
            }
            "--count" => {
                i += 1;
                let v = args.get(i).ok_or("--count requires a value")?;
                count = Some(v.parse::<u64>().map_err(|_| format!("Invalid count '{v}'"))?);
            }
            "--quiet" => quiet = true,
            "--no-logs" => fetch_logs = false,
            other => return Err(format!("Unknown monitor option '{other}'")),
        }
        i += 1;
    }

    let mut recent = store::load_recent_history(1);
    let mut system_logs = store::load_recent_logs(store::MAX_IN_MEMORY_LOGS);
    let mut offline_since: Option<DateTime<Local>> = None;
    let mut last_trace_at: Option<DateTime<Local>> = None;

    println!(
        "NetMonitor CLI monitoring every {interval_secs}s (saving to data/). Press Ctrl+C to stop."
    );

    if fetch_logs {
        let initial_logs = monitor::fetch_system_logs().await;
        let added = store::merge_and_save_logs(&mut system_logs, initial_logs);
        if added > 0 && !quiet {
            println!("Synced {added} new Windows network event log entries.");
        }
    }

    let mut prev_status: Option<OverallStatus> = None;
    let mut iter: u64 = 0;
    let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        ticker.tick().await;
        iter += 1;

        let prev_iface = recent.last().map(|s| s.interface.clone());
        let prev_ts = recent.last().map(|s| s.timestamp);
        let snap = monitor::run_probe(prev_iface, prev_ts).await;

        let new_incidents =
            store::detect_incidents(recent.last(), &snap, &mut offline_since);
        let has_notable = new_incidents
            .iter()
            .any(|inc| matches!(inc.severity, Severity::Critical | Severity::Warning));
        let severe_loss =
            snap.status == OverallStatus::Offline || snap.external_loss_pct() >= 50.0;

        store::append_snapshot(&snap);
        for inc in &new_incidents {
            store::append_incident(inc);
        }

        let status_changed = prev_status != Some(snap.status);
        prev_status = Some(snap.status);

        if !quiet || status_changed || !new_incidents.is_empty() {
            println!("{}", format_snapshot_line(&snap));
        }
        for inc in &new_incidents {
            println!(
                "  [{} {}] {} — {}",
                inc.severity.label(),
                inc.category,
                inc.summary,
                inc.hint
            );
        }

        if has_notable && fetch_logs {
            let logs = monitor::fetch_system_logs().await;
            let added = store::merge_and_save_logs(&mut system_logs, logs);
            if added > 0 {
                println!("  [LOG] Captured {added} new Windows network event log entries.");
            }
        }

        let trace_ok = last_trace_at
            .map(|t| (Local::now() - t).num_seconds() >= 60)
            .unwrap_or(true);
        if severe_loss && trace_ok {
            last_trace_at = Some(Local::now());
            let rep = monitor::run_traceroute(
                "1.1.1.1".to_string(),
                "CLI auto-captured during outage / severe loss".to_string(),
            )
            .await;
            store::append_traceroute(&rep);
            println!("  [TRACE] Saved {} hops to data/traceroutes.jsonl", rep.hops.len());
        }

        recent.clear();
        recent.push(snap);

        if let Some(max) = count {
            if iter >= max {
                break;
            }
        }
    }

    Ok(())
}

#[derive(Clone, Copy)]
enum ReportFormat {
    Text,
    Json,
    Csv,
}

fn cmd_report(args: &[String]) -> Result<(), String> {
    let mut from: Option<DateTime<Local>> = None;
    let mut to: Option<DateTime<Local>> = None;
    let mut format = ReportFormat::Text;
    let mut data_dir = PathBuf::from("data");

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--from" => {
                i += 1;
                let v = args.get(i).ok_or("--from requires a timestamp")?;
                from = Some(parse_timestamp_arg(v, false)?);
            }
            "--to" => {
                i += 1;
                let v = args.get(i).ok_or("--to requires a timestamp")?;
                to = Some(parse_timestamp_arg(v, true)?);
            }
            "--last" => {
                i += 1;
                let v = args.get(i).ok_or("--last requires a duration (e.g. 2h)")?;
                let dur = parse_duration_arg(v)?;
                let now = Local::now();
                from = Some(now - dur);
                to = Some(now);
            }
            "--format" => {
                i += 1;
                let v = args.get(i).ok_or("--format requires text, json, or csv")?;
                format = match v.to_ascii_lowercase().as_str() {
                    "text" => ReportFormat::Text,
                    "json" => ReportFormat::Json,
                    "csv" => ReportFormat::Csv,
                    other => return Err(format!("Unknown format '{other}'. Use text, json, or csv.")),
                };
            }
            "--json" => format = ReportFormat::Json,
            "--csv" => format = ReportFormat::Csv,
            "--data-dir" => {
                i += 1;
                let v = args.get(i).ok_or("--data-dir requires a path")?;
                data_dir = PathBuf::from(v);
            }
            other => return Err(format!("Unknown report option '{other}'")),
        }
        i += 1;
    }

    let range = TimeRange { from, to };
    match format {
        ReportFormat::Csv => {
            print!("{}", format_csv_report(&data_dir, &range));
        }
        ReportFormat::Json => {
            let report = build_report(&data_dir, &range);
            let json = serde_json::to_string_pretty(&report)
                .map_err(|e| format!("Failed to serialize report: {e}"))?;
            println!("{json}");
        }
        ReportFormat::Text => {
            let report = build_report(&data_dir, &range);
            print!("{}", format_text_report(&report));
        }
    }
    Ok(())
}

async fn cmd_probe(args: &[String]) -> Result<(), String> {
    let mut save = false;
    let mut json_out = false;
    let mut check_ipv6 = false;
    for a in args {
        match a.as_str() {
            "--save" => save = true,
            "--json" => json_out = true,
            "--ipv6" => check_ipv6 = true,
            other => return Err(format!("Unknown probe option '{other}'")),
        }
    }

    let prev = store::load_recent_history(1);
    let prev_iface = prev.last().map(|s| s.interface.clone());
    let prev_ts = prev.last().map(|s| s.timestamp);
    let mut snap = monitor::run_probe(prev_iface, prev_ts).await;

    if check_ipv6 {
        let (label, target) = monitor::IPV6_PING_TARGET;
        let v6 = tokio::task::spawn_blocking(move || monitor::ping_host_v6_burst(label, target, 3))
            .await
            .map_err(|e| format!("IPv6 probe failed: {e}"))?;
        snap.pings.push(v6);
    }

    if save {
        let mut offline_since = None;
        let incs = store::detect_incidents(prev.last(), &snap, &mut offline_since);
        store::append_snapshot(&snap);
        for inc in &incs {
            store::append_incident(inc);
        }
        if !json_out {
            println!("Saved snapshot (+{} incidents) to data/.", incs.len());
        }
    }

    if json_out {
        let json = serde_json::to_string_pretty(&snap)
            .map_err(|e| format!("Failed to serialize snapshot: {e}"))?;
        println!("{json}");
        return Ok(());
    }

    println!("{}", format_snapshot_line(&snap));
    for p in &snap.pings {
        let v = p.ip_version.unwrap_or(4);
        println!(
            "  PING [v{v}] {:<14} ({:<20}) sent={} recv={} loss={:.0}% avg={} jitter={}",
            p.label,
            p.target,
            p.sent,
            p.received,
            p.loss_pct,
            fmt_opt_ms(p.latency_ms),
            fmt_opt_ms(p.jitter_ms)
        );
    }
    for d in &snap.dns {
        let mode = if d.uncached { "UDP:53" } else { "OS" };
        println!(
            "  DNS  [{:<6}] {:<28} {} -> {}",
            mode,
            d.domain,
            fmt_opt_ms(d.latency_ms),
            d.resolved_ip.as_deref().unwrap_or("FAIL")
        );
    }
    for h in &snap.http {
        let status = h
            .status_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "FAIL".to_string());
        println!(
            "  HTTP [{:<4}] {:<18} {} -> {}",
            status,
            h.label,
            fmt_opt_ms(h.latency_ms),
            h.error.as_deref().unwrap_or("OK")
        );
    }
    if snap.wifi.connected {
        println!(
            "  WIFI {} | {} ch{} | {}% | BSSID {} | RX/TX {:?}/{:?} Mbps",
            snap.wifi.ssid.as_deref().unwrap_or("?"),
            snap.wifi.band.as_deref().unwrap_or("?"),
            snap.wifi.channel.as_deref().unwrap_or("?"),
            snap.wifi.signal_percent.unwrap_or(0),
            snap.wifi.bssid.as_deref().unwrap_or("—"),
            snap.wifi.rx_rate_mbps,
            snap.wifi.tx_rate_mbps
        );
    }
    println!(
        "  NIC  {} (64-bit={}) | Δerr={} Δdrop={} | rx_mbps={:?} tx_mbps={:?}",
        snap.interface.adapter_name.as_deref().unwrap_or("—"),
        snap.interface.is_64bit,
        snap.interface.delta_errors,
        snap.interface.delta_discards,
        snap.interface.rx_mbps,
        snap.interface.tx_mbps
    );

    Ok(())
}

async fn cmd_serve(args: &[String]) -> Result<(), String> {
    let mut bind = "0.0.0.0:9876".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bind" => {
                i += 1;
                bind = args.get(i).ok_or("--bind requires an address")?.to_string();
            }
            other => return Err(format!("Unknown serve option '{other}'")),
        }
        i += 1;
    }
    speedtest::run_server(&bind).await
}

async fn cmd_speedtest(args: &[String]) -> Result<(), String> {
    let mut target: Option<String> = None;
    let mut duration_secs: u64 = 3;
    let mut json_out = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--duration" => {
                i += 1;
                let v = args.get(i).ok_or("--duration requires seconds")?;
                duration_secs = v.parse::<u64>().map_err(|_| format!("Invalid duration '{v}'"))?;
                if duration_secs == 0 {
                    return Err("--duration must be at least 1 second".to_string());
                }
            }
            "--json" => json_out = true,
            arg if arg.starts_with('-') => return Err(format!("Unknown speedtest option '{arg}'")),
            pos => target = Some(pos.to_string()),
        }
        i += 1;
    }

    let addr = target.ok_or("Usage: netmonitor-cli speedtest <host:port> [--duration <secs>] [--json]")?;
    let res = speedtest::run_client(&addr, Duration::from_secs(duration_secs)).await?;

    if json_out {
        let json = serde_json::to_string_pretty(&res)
            .map_err(|e| format!("Failed to serialize speedtest result: {e}"))?;
        println!("{json}");
    } else {
        print!("{}", speedtest::format_speedtest_text(&res));
    }
    Ok(())
}

fn format_snapshot_line(s: &HealthSnapshot) -> String {
    let gw = fmt_opt_ms(s.gateway_ping().and_then(|p| p.latency_ms));
    let ext = fmt_opt_ms(s.avg_external_ping_ms());
    let jit = s
        .avg_external_jitter_ms()
        .map(|j| format!(" j{j:.1}"))
        .unwrap_or_default();
    let dns = fmt_opt_ms(s.avg_uncached_dns_ms().or_else(|| s.avg_dns_ms()));
    let wifi = if s.wifi.connected {
        format!(
            "{}% {}",
            s.wifi.signal_percent.unwrap_or(0),
            s.wifi.band.as_deref().unwrap_or("")
        )
    } else if s.wifi.available {
        "Wi-Fi down".to_string()
    } else {
        "Wired".to_string()
    };
    let rate = match (s.interface.rx_mbps, s.interface.tx_mbps) {
        (Some(r), Some(t)) => format!(" | ↓{r:.1} ↑{t:.1} Mbps"),
        _ => String::new(),
    };
    let notes = if s.notes.is_empty() {
        String::new()
    } else {
        format!(" | {}", s.notes.join("; "))
    };
    format!(
        "[{}] {:<8} | GW {gw} | Ext {ext}{jit} loss {:.0}% | DNS {dns} | {wifi}{rate}{notes}",
        s.timestamp.format("%H:%M:%S"),
        s.status.label(),
        s.external_loss_pct(),
    )
}

fn fmt_opt_ms(v: Option<f32>) -> String {
    v.map(|x| if x < 1.0 { "<1ms".to_string() } else { format!("{x:.1}ms") })
        .unwrap_or_else(|| "timeout".to_string())
}
