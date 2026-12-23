use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream, ToSocketAddrs, UdpSocket};
use std::process::Command;
use std::time::{Duration, Instant};

use chrono::{DateTime, Local};
use serde::Deserialize;

use crate::models::{
    DnsResult, HealthSnapshot, HttpResult, InterfaceStats, OverallStatus, PingResult,
    SystemLogEntry, TracerouteReport, WifiInfo,
};

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x08000000;

pub const WELL_KNOWN_PINGS: &[(&str, &str)] = &[
    ("Cloudflare", "1.1.1.1"),
    ("Google", "8.8.8.8"),
    ("Quad9", "9.9.9.9"),
];

pub const DNS_TARGETS: &[&str] = &["cloudflare.com", "google.com", "example.com"];

pub const HTTP_TARGETS: &[(&str, &str)] = &[
    ("Cloudflare HTTP", "http://cp.cloudflare.com/generate_204"),
    ("Google HTTP", "http://connectivitycheck.gstatic.com/generate_204"),
];

pub const IPV6_PING_TARGET: (&str, &str) = ("Cloudflare IPv6", "2606:4700:4700::1111");

const BURST_COUNT: u32 = 3;

fn hidden_command(program: &str) -> Command {
    let mut cmd = Command::new(program);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

pub async fn run_probe(
    prev_iface: Option<InterfaceStats>,
    prev_timestamp: Option<DateTime<Local>>,
) -> HealthSnapshot {
    let now = Local::now();
    let elapsed_secs = prev_timestamp
        .map(|t| ((now - t).num_milliseconds() as f32 / 1000.0).max(0.5))
        .unwrap_or(0.0);

    let gateway_handle = tokio::task::spawn_blocking(detect_default_gateway);
    let wifi_handle = tokio::task::spawn_blocking(check_wifi);

    let gateway = gateway_handle.await.ok().flatten();
    let gw_for_dns = gateway.clone();

    let wifi = wifi_handle.await.unwrap_or_default();
    let preferred_adapter = wifi.description.clone();
    let iface_handle = tokio::task::spawn_blocking(move || {
        check_interface_stats(prev_iface, elapsed_secs, preferred_adapter.as_deref())
    });

    let mut ping_handles = Vec::new();
    if let Some(gw) = gateway {
        ping_handles.push(tokio::task::spawn_blocking(move || {
            ping_host_burst("Gateway", &gw, true, BURST_COUNT)
        }));
    }
    for (label, target) in WELL_KNOWN_PINGS {
        let l = (*label).to_string();
        let t = (*target).to_string();
        ping_handles.push(tokio::task::spawn_blocking(move || {
            ping_host_burst(&l, &t, false, BURST_COUNT)
        }));
    }

    let mut http_handles = Vec::new();
    for (label, url) in HTTP_TARGETS {
        let l = (*label).to_string();
        let u = (*url).to_string();
        http_handles.push(tokio::task::spawn_blocking(move || check_http_probe(&l, &u)));
    }

    let mut dns_handles = Vec::new();
    // Direct UDP port-53 uncached probes bypass Windows DNS cache
    dns_handles.push(tokio::task::spawn_blocking(|| {
        query_dns_udp("cloudflare.com", "1.1.1.1")
    }));
    if let Some(gw_ip) = gw_for_dns {
        dns_handles.push(tokio::task::spawn_blocking(move || {
            query_dns_udp("google.com", &gw_ip)
        }));
    }
    // Keep OS resolver checks for comparison (shows local cache vs upstream)
    for domain in DNS_TARGETS {
        let d = (*domain).to_string();
        dns_handles.push(tokio::task::spawn_blocking(move || resolve_dns_os(&d)));
    }

    let mut pings = Vec::with_capacity(ping_handles.len());
    for h in ping_handles {
        if let Ok(r) = h.await {
            pings.push(r);
        }
    }

    let mut dns = Vec::with_capacity(dns_handles.len());
    for h in dns_handles {
        if let Ok(r) = h.await {
            dns.push(r);
        }
    }

    let mut http = Vec::with_capacity(http_handles.len());
    for h in http_handles {
        if let Ok(r) = h.await {
            http.push(r);
        }
    }

    let interface = iface_handle.await.unwrap_or_default();
    let (status, notes) = classify_snapshot(&pings, &dns, &http, &wifi, &interface);

    HealthSnapshot {
        timestamp: Local::now(),
        status,
        pings,
        dns,
        http,
        wifi,
        interface,
        notes,
    }
}

pub async fn fetch_system_logs() -> Vec<SystemLogEntry> {
    tokio::task::spawn_blocking(read_windows_network_logs)
        .await
        .unwrap_or_default()
}

pub async fn run_traceroute(target: String, reason: String) -> TracerouteReport {
    let t = target.clone();
    let hops = tokio::task::spawn_blocking(move || exec_traceroute(&t))
        .await
        .unwrap_or_default();
    TracerouteReport {
        timestamp: Local::now(),
        target,
        reason,
        hops,
    }
}

fn classify_snapshot(
    pings: &[PingResult],
    dns: &[DnsResult],
    http: &[HttpResult],
    wifi: &WifiInfo,
    iface: &InterfaceStats,
) -> (OverallStatus, Vec<String>) {
    let mut notes = Vec::new();
    let ext: Vec<&PingResult> = pings.iter().filter(|p| !p.is_gateway).collect();
    let ext_any_ok = ext.iter().any(|p| p.success);
    let gw_ok = pings.iter().find(|p| p.is_gateway).map(|p| p.success);
    let dns_fail = dns.iter().filter(|d| !d.success).count();
    let http_fail = http.iter().filter(|h| !h.success).count();

    if !ext_any_ok && !ext.is_empty() {
        if gw_ok == Some(false) {
            notes.push("Gateway unreachable (local Wi-Fi / router issue)".to_string());
        } else if gw_ok == Some(true) {
            notes.push("Gateway reachable, all external IPs timed out (ISP / upstream)".to_string());
        } else {
            notes.push("All external pings timed out".to_string());
        }
        return (OverallStatus::Offline, notes);
    }

    let mut degraded = false;

    if gw_ok == Some(false) {
        degraded = true;
        notes.push("Gateway ping failed".to_string());
    }

    // Check burst packet loss across external targets
    let sent_sum: u32 = ext.iter().map(|p| p.sent).sum();
    let recv_sum: u32 = ext.iter().map(|p| p.received).sum();
    if sent_sum > 0 && recv_sum < sent_sum {
        degraded = true;
        let lost = sent_sum - recv_sum;
        let pct = (lost as f32 / sent_sum as f32) * 100.0;
        notes.push(format!("External packet loss: {lost}/{sent_sum} ({pct:.0}%)"));
    }

    if dns_fail > 0 {
        degraded = true;
        notes.push(format!("{dns_fail}/{} DNS lookups failed", dns.len()));
    }

    if !http.is_empty() && http_fail == http.len() {
        degraded = true;
        notes.push(
            "All HTTP connectivity checks failed (possible captive portal or proxy issue)"
                .to_string(),
        );
    }

    if let Some(max_ms) = ext.iter().filter_map(|p| p.latency_ms).reduce(f32::max) {
        if max_ms > 150.0 {
            degraded = true;
            notes.push(format!("High latency spike ({max_ms:.0} ms)"));
        }
    }

    if let Some(max_jitter) = ext.iter().filter_map(|p| p.jitter_ms).reduce(f32::max) {
        if max_jitter > 50.0 {
            degraded = true;
            notes.push(format!("High jitter ({max_jitter:.0} ms)"));
        }
    }

    if wifi.available && wifi.connected {
        if let Some(sig) = wifi.signal_percent {
            if sig < 50 {
                degraded = true;
                notes.push(format!("Weak Wi-Fi signal ({sig}%)"));
            }
        }
    } else if wifi.available && !wifi.connected {
        notes.push("Wi-Fi disconnected".to_string());
    }

    if iface.delta_errors > 0 || iface.delta_discards > 0 {
        degraded = true;
        notes.push(format!(
            "Interface +{} errors, +{} discards",
            iface.delta_errors, iface.delta_discards
        ));
    }

    let status = if degraded {
        OverallStatus::Degraded
    } else {
        OverallStatus::Healthy
    };
    (status, notes)
}

pub fn detect_default_gateway() -> Option<String> {
    let output = hidden_command("route")
        .args(["print", "0.0.0.0"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    parse_default_gateway(&text)
}

pub fn parse_default_gateway(text: &str) -> Option<String> {
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 4 && parts[0] == "0.0.0.0" && parts[1] == "0.0.0.0" {
            let gw = parts[2];
            if gw != "On-link" && gw.split('.').count() == 4 {
                return Some(gw.to_string());
            }
        }
    }
    None
}

fn ping_host_burst(label: &str, target: &str, is_gateway: bool, count: u32) -> PingResult {
    let count_str = count.to_string();
    let result = hidden_command("ping")
        .args(["-n", &count_str, "-w", "1000", target])
        .output();

    match result {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stdout);
            parse_ping_burst(label, target, is_gateway, count, &text)
        }
        Err(e) => PingResult {
            label: label.to_string(),
            target: target.to_string(),
            is_gateway,
            latency_ms: None,
            min_ms: None,
            max_ms: None,
            jitter_ms: None,
            sent: count,
            received: 0,
            loss_pct: 100.0,
            ip_version: Some(4),
            success: false,
            error: Some(e.to_string()),
        },
    }
}

pub fn parse_ping_burst(
    label: &str,
    target: &str,
    is_gateway: bool,
    sent: u32,
    output: &str,
) -> PingResult {
    let mut samples: Vec<f32> = Vec::new();
    let lower = output.to_ascii_lowercase();

    for line in lower.lines() {
        if let Some(ms) = parse_ping_line_ms(line) {
            samples.push(ms);
        }
    }

    let received = samples.len() as u32;
    let sent_eff = sent.max(received).max(1);
    let loss_pct = ((sent_eff - received) as f32 / sent_eff as f32) * 100.0;

    if !samples.is_empty() {
        let min_ms = samples.iter().copied().fold(f32::INFINITY, f32::min);
        let max_ms = samples.iter().copied().fold(f32::NEG_INFINITY, f32::max);
        let avg_ms = samples.iter().sum::<f32>() / samples.len() as f32;
        let jitter_ms = if samples.len() >= 2 {
            let diffs: f32 = samples.windows(2).map(|w| (w[1] - w[0]).abs()).sum();
            Some(diffs / (samples.len() - 1) as f32)
        } else {
            Some(0.0)
        };

        PingResult {
            label: label.to_string(),
            target: target.to_string(),
            is_gateway,
            latency_ms: Some(avg_ms),
            min_ms: Some(min_ms),
            max_ms: Some(max_ms),
            jitter_ms,
            sent: sent_eff,
            received,
            loss_pct,
            ip_version: Some(4),
            success: true,
            error: if received < sent_eff {
                Some(format!("{received}/{sent_eff} replies"))
            } else {
                None
            },
        }
    } else {
        let err = output
            .lines()
            .map(str::trim)
            .find(|l| {
                let ll = l.to_ascii_lowercase();
                ll.contains("timed out")
                    || ll.contains("unreachable")
                    || ll.contains("general failure")
                    || ll.contains("transmit failed")
            })
            .unwrap_or("No reply")
            .to_string();
        PingResult {
            label: label.to_string(),
            target: target.to_string(),
            is_gateway,
            latency_ms: None,
            min_ms: None,
            max_ms: None,
            jitter_ms: None,
            sent: sent_eff,
            received: 0,
            loss_pct: 100.0,
            ip_version: Some(4),
            success: false,
            error: Some(err),
        }
    }
}

fn parse_ping_line_ms(lower_line: &str) -> Option<f32> {
    if let Some(idx) = lower_line.find("time<") {
        let rest = &lower_line[idx + 5..];
        let num: String = rest
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        if let Ok(v) = num.parse::<f32>() {
            return Some(v.min(1.0) * 0.5);
        }
    }
    if let Some(idx) = lower_line.find("time=") {
        let rest = &lower_line[idx + 5..];
        let num: String = rest
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        if let Ok(v) = num.parse::<f32>() {
            return Some(v);
        }
    }
    None
}

/// Pure-Rust direct UDP port-53 A-record query to bypass Windows local DNS cache.
fn query_dns_udp(domain: &str, resolver_ip: &str) -> DnsResult {
    let label = format!("{domain} @{resolver_ip}");
    let Ok(ip) = resolver_ip.parse::<Ipv4Addr>() else {
        return DnsResult {
            domain: label,
            resolver: Some(resolver_ip.to_string()),
            uncached: true,
            latency_ms: None,
            success: false,
            resolved_ip: None,
            error: Some("Invalid resolver IP".to_string()),
        };
    };

    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return DnsResult {
            domain: label,
            resolver: Some(resolver_ip.to_string()),
            uncached: true,
            latency_ms: None,
            success: false,
            resolved_ip: None,
            error: Some("UDP bind failed".to_string()),
        };
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(1500)));
    let _ = sock.set_write_timeout(Some(Duration::from_millis(1000)));

    let tx_id: u16 = (Local::now().timestamp_subsec_nanos() & 0xFFFF) as u16;
    let query = build_dns_query(domain, tx_id);
    let dest = SocketAddrV4::new(ip, 53);

    let started = Instant::now();
    if let Err(e) = sock.send_to(&query, dest) {
        return DnsResult {
            domain: label,
            resolver: Some(resolver_ip.to_string()),
            uncached: true,
            latency_ms: None,
            success: false,
            resolved_ip: None,
            error: Some(e.to_string()),
        };
    }

    let mut buf = [0u8; 512];
    match sock.recv_from(&mut buf) {
        Ok((len, _)) => {
            let elapsed_ms = started.elapsed().as_secs_f32() * 1000.0;
            let resolved_ip = parse_dns_first_a(&buf[..len], tx_id);
            let ok = resolved_ip.is_some();
            DnsResult {
                domain: label,
                resolver: Some(resolver_ip.to_string()),
                uncached: true,
                latency_ms: ok.then_some(elapsed_ms),
                success: ok,
                resolved_ip,
                error: if ok {
                    None
                } else {
                    Some("No A record".to_string())
                },
            }
        }
        Err(e) => DnsResult {
            domain: label,
            resolver: Some(resolver_ip.to_string()),
            uncached: true,
            latency_ms: None,
            success: false,
            resolved_ip: None,
            error: Some(e.to_string()),
        },
    }
}

pub fn build_dns_query(domain: &str, tx_id: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // RD=1 standard query
    pkt.extend_from_slice(&[0x00, 0x01]); // QDCOUNT=1
    pkt.extend_from_slice(&[0x00, 0x00]); // ANCOUNT=0
    pkt.extend_from_slice(&[0x00, 0x00]); // NSCOUNT=0
    pkt.extend_from_slice(&[0x00, 0x00]); // ARCOUNT=0
    for part in domain.split('.') {
        let bytes = part.as_bytes();
        pkt.push(bytes.len() as u8);
        pkt.extend_from_slice(bytes);
    }
    pkt.push(0x00); // end of QNAME
    pkt.extend_from_slice(&[0x00, 0x01]); // QTYPE=A
    pkt.extend_from_slice(&[0x00, 0x01]); // QCLASS=IN
    pkt
}

pub fn parse_dns_first_a(pkt: &[u8], expected_tx_id: u16) -> Option<String> {
    if pkt.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([pkt[0], pkt[1]]);
    if id != expected_tx_id {
        return None;
    }
    let rcode = pkt[3] & 0x0F;
    if rcode != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    if ancount == 0 {
        return None;
    }

    let mut pos = 12;
    // Skip question section
    for _ in 0..qdcount {
        pos = skip_dns_name(pkt, pos)?;
        pos = pos.checked_add(4)?;
        if pos > pkt.len() {
            return None;
        }
    }

    // Parse answers for first A record (type=1, class=1, rdlen=4)
    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            return None;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            let ip = Ipv4Addr::new(pkt[pos], pkt[pos + 1], pkt[pos + 2], pkt[pos + 3]);
            return Some(ip.to_string());
        }
        pos += rdlen;
    }
    None
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        if pos >= pkt.len() {
            return None;
        }
        let b = pkt[pos];
        if b == 0 {
            return Some(pos + 1);
        }
        if (b & 0xC0) == 0xC0 {
            return Some(pos + 2);
        }
        pos = pos.checked_add(1 + b as usize)?;
    }
}

fn resolve_dns_os(domain: &str) -> DnsResult {
    let started = Instant::now();
    let addr_str = format!("{domain}:443");
    match addr_str.to_socket_addrs() {
        Ok(mut addrs) => {
            let elapsed_ms = started.elapsed().as_secs_f32() * 1000.0;
            let resolved_ip = addrs.next().map(|a| a.ip().to_string());
            DnsResult {
                domain: domain.to_string(),
                resolver: Some("OS Cache".to_string()),
                uncached: false,
                latency_ms: Some(elapsed_ms),
                success: resolved_ip.is_some(),
                resolved_ip,
                error: None,
            }
        }
        Err(e) => DnsResult {
            domain: domain.to_string(),
            resolver: Some("OS Cache".to_string()),
            uncached: false,
            latency_ms: None,
            success: false,
            resolved_ip: None,
            error: Some(e.to_string()),
        },
    }
}

fn check_wifi() -> WifiInfo {
    let output = hidden_command("netsh")
        .args(["wlan", "show", "interfaces"])
        .output();
    match output {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stdout);
            parse_netsh_wifi(&text)
        }
        Err(_) => WifiInfo {
            available: false,
            state: "Unavailable".to_string(),
            ..Default::default()
        },
    }
}

pub fn parse_netsh_wifi(text: &str) -> WifiInfo {
    let lower = text.to_ascii_lowercase();
    if lower.contains("no wireless interface")
        || lower.contains("not running")
        || text.trim().is_empty()
    {
        return WifiInfo {
            available: false,
            connected: false,
            state: "No Wi-Fi adapter".to_string(),
            ..Default::default()
        };
    }

    let mut info = WifiInfo {
        available: true,
        state: "Disconnected".to_string(),
        ..Default::default()
    };

    for raw in text.lines() {
        let Some((k, v)) = raw.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match key.as_str() {
            "description" => {
                if !val.is_empty() {
                    info.description = Some(val.to_string());
                }
            }
            "state" => {
                info.state = val.to_string();
                info.connected = val.eq_ignore_ascii_case("connected");
            }
            "ssid" => {
                if !val.is_empty() {
                    info.ssid = Some(val.to_string());
                }
            }
            "bssid" => {
                if !val.is_empty() {
                    info.bssid = Some(val.to_string());
                }
            }
            "signal" => {
                if let Some(num) = val.strip_suffix('%') {
                    info.signal_percent = num.trim().parse::<u32>().ok();
                }
            }
            "radio type" => {
                if !val.is_empty() {
                    info.radio_type = Some(val.to_string());
                }
            }
            "band" => {
                if !val.is_empty() {
                    info.band = Some(val.to_string());
                }
            }
            "channel" => {
                if !val.is_empty() {
                    info.channel = Some(val.to_string());
                }
            }
            "receive rate (mbps)" => {
                info.rx_rate_mbps = val.parse::<f32>().ok();
            }
            "transmit rate (mbps)" => {
                info.tx_rate_mbps = val.parse::<f32>().ok();
            }
            _ => {}
        }
    }

    info
}

#[derive(Debug, Deserialize)]
struct PsAdapterStat {
    name: String,
    desc: String,
    rx_bytes: u64,
    tx_bytes: u64,
    rx_discards: u64,
    tx_discards: u64,
    rx_errors: u64,
    tx_errors: u64,
}

fn check_interface_stats(
    prev: Option<InterfaceStats>,
    elapsed_secs: f32,
    preferred_desc: Option<&str>,
) -> InterfaceStats {
    let mut stats = fetch_64bit_adapter_stats(preferred_desc)
        .unwrap_or_else(fetch_netstat_e_fallback);

    if let Some(p) = prev {
        // Only compute deltas when both samples came from the same adapter/mode
        let same_source = p.is_64bit == stats.is_64bit && p.adapter_name == stats.adapter_name;
        if same_source {
            let curr_disc = stats.rx_discards.saturating_add(stats.tx_discards);
            let prev_disc = p.rx_discards.saturating_add(p.tx_discards);
            let curr_err = stats.rx_errors.saturating_add(stats.tx_errors);
            let prev_err = p.rx_errors.saturating_add(p.tx_errors);
            stats.delta_discards = curr_disc.saturating_sub(prev_disc);
            stats.delta_errors = curr_err.saturating_sub(prev_err);

            if elapsed_secs > 0.4 && stats.rx_bytes >= p.rx_bytes && stats.tx_bytes >= p.tx_bytes {
                let rx_diff = (stats.rx_bytes - p.rx_bytes) as f32;
                let tx_diff = (stats.tx_bytes - p.tx_bytes) as f32;
                stats.rx_mbps = Some((rx_diff * 8.0) / (elapsed_secs * 1_000_000.0));
                stats.tx_mbps = Some((tx_diff * 8.0) / (elapsed_secs * 1_000_000.0));
            }
        }
    }

    stats
}

fn fetch_64bit_adapter_stats(preferred_desc: Option<&str>) -> Option<InterfaceStats> {
    let script = r#"
$up = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' })
if ($up.Count -eq 0) { return }
$items = foreach ($a in $up) {
  $st = Get-NetAdapterStatistics -Name $a.Name -ErrorAction SilentlyContinue
  if ($st) {
    [PSCustomObject]@{
      name = $a.Name
      desc = $a.InterfaceDescription
      rx_bytes = [uint64]$st.ReceivedBytes
      tx_bytes = [uint64]$st.SentBytes
      rx_discards = [uint64]$st.ReceivedDiscardedPackets
      tx_discards = [uint64]$st.OutboundDiscardedPackets
      rx_errors = [uint64]$st.ReceivedPacketErrors
      tx_errors = [uint64]$st.OutboundPacketErrors
    }
  }
}
$items | ConvertTo-Json -Compress
"#;

    let output = hidden_command("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    parse_ps_adapter_stats(&text, preferred_desc)
}

pub fn parse_ps_adapter_stats(json: &str, preferred_desc: Option<&str>) -> Option<InterfaceStats> {
    if json.is_empty() || json == "null" {
        return None;
    }
    let list: Vec<PsAdapterStat> = if json.starts_with('[') {
        serde_json::from_str(json).ok()?
    } else {
        vec![serde_json::from_str(json).ok()?]
    };
    if list.is_empty() {
        return None;
    }

    let chosen = preferred_desc
        .and_then(|d| {
            let dl = d.to_ascii_lowercase();
            list.iter()
                .find(|a| a.desc.to_ascii_lowercase().contains(&dl) || dl.contains(&a.desc.to_ascii_lowercase()))
        })
        .or_else(|| list.iter().max_by_key(|a| a.rx_bytes + a.tx_bytes))?;

    Some(InterfaceStats {
        adapter_name: Some(chosen.name.clone()),
        is_64bit: true,
        rx_bytes: chosen.rx_bytes,
        tx_bytes: chosen.tx_bytes,
        rx_discards: chosen.rx_discards,
        tx_discards: chosen.tx_discards,
        rx_errors: chosen.rx_errors,
        tx_errors: chosen.tx_errors,
        delta_discards: 0,
        delta_errors: 0,
        rx_mbps: None,
        tx_mbps: None,
    })
}

fn fetch_netstat_e_fallback() -> InterfaceStats {
    let output = hidden_command("netstat").arg("-e").output();
    let Ok(out) = output else {
        return InterfaceStats::default();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    parse_netstat_e(&text)
}

pub fn parse_netstat_e(text: &str) -> InterfaceStats {
    let mut stats = InterfaceStats::default();
    for raw in text.lines() {
        let parts: Vec<&str> = raw.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        let label = parts[0].to_ascii_lowercase();
        let recv = parts[parts.len() - 2].parse::<u64>().unwrap_or(0);
        let sent = parts[parts.len() - 1].parse::<u64>().unwrap_or(0);
        match label.as_str() {
            "bytes" => {
                stats.rx_bytes = recv;
                stats.tx_bytes = sent;
            }
            "discards" => {
                stats.rx_discards = recv;
                stats.tx_discards = sent;
            }
            "errors" => {
                stats.rx_errors = recv;
                stats.tx_errors = sent;
            }
            _ => {}
        }
    }
    stats
}

fn exec_traceroute(target: &str) -> Vec<String> {
    let output = hidden_command("tracert")
        .args(["-d", "-h", "6", "-w", "800", target])
        .output();
    let Ok(out) = output else {
        return vec!["tracert failed to start".to_string()];
    };
    let text = String::from_utf8_lossy(&out.stdout);
    parse_traceroute_hops(&text)
}

pub fn parse_traceroute_hops(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| {
            let first = l.split_whitespace().next().unwrap_or("");
            !first.is_empty() && first.chars().all(|c| c.is_ascii_digit())
        })
        .map(|l| l.to_string())
        .collect()
}

fn read_windows_network_logs() -> Vec<SystemLogEntry> {
    let script = r#"
$events = @()
try {
  $w = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-WLAN-AutoConfig/Operational'; Level = 1,2,3,4 } -MaxEvents 12 -ErrorAction SilentlyContinue
  if ($w) { $events += $w }
} catch {}
try {
  $s = Get-WinEvent -FilterHashtable @{ LogName = 'System'; Level = 1,2,3; ProviderName = @('Microsoft-Windows-DNS-Client','Tcpip','Microsoft-Windows-NDIS','Netwtw10','Netwtw12','Netwtw14','e1rexpress','e1dexpress') } -MaxEvents 18 -ErrorAction SilentlyContinue
  if ($s) { $events += $s }
} catch {}
$events | Sort-Object TimeCreated -Descending | Select-Object -First 25 | ForEach-Object {
  [PSCustomObject]@{
    timestamp = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
    source = $_.ProviderName
    level = $_.LevelDisplayName
    event_id = $_.Id.ToString()
    message = (($_.Message -replace '[\r\n]+', ' ').Trim())
  }
} | ConvertTo-Json -Compress
"#;

    let output = hidden_command("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output();

    let Ok(out) = output else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.is_empty() || text == "null" {
        return Vec::new();
    }

    if let Ok(list) = serde_json::from_str::<Vec<SystemLogEntry>>(&text) {
        return list;
    }
    if let Ok(single) = serde_json::from_str::<SystemLogEntry>(&text) {
        return vec![single];
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_burst_ping_with_jitter_and_loss() {
        let sample = "
Pinging 1.1.1.1 with 32 bytes of data:
Reply from 1.1.1.1: bytes=32 time=10ms TTL=57
Request timed out.
Reply from 1.1.1.1: bytes=32 time=18ms TTL=57
";
        let res = parse_ping_burst("Cloudflare", "1.1.1.1", false, 3, sample);
        assert!(res.success);
        assert_eq!(res.sent, 3);
        assert_eq!(res.received, 2);
        assert!((res.loss_pct - 33.333).abs() < 0.2);
        assert_eq!(res.min_ms, Some(10.0));
        assert_eq!(res.max_ms, Some(18.0));
        assert_eq!(res.latency_ms, Some(14.0));
        assert_eq!(res.jitter_ms, Some(8.0));
    }

    #[test]
    fn parses_sub_ms_ping_line() {
        assert_eq!(parse_ping_line_ms("reply from 192.168.1.254: time<1ms ttl=64"), Some(0.5));
        assert_eq!(parse_ping_line_ms("request timed out."), None);
    }

    #[test]
    fn parses_default_gateway() {
        let sample = "
          0.0.0.0          0.0.0.0      192.168.1.254     192.168.1.42     35
        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331
";
        assert_eq!(parse_default_gateway(sample), Some("192.168.1.254".to_string()));
    }

    #[test]
    fn parses_netsh_wifi_with_bssid_and_description() {
        let sample = "
    Name                   : Wi-Fi
    Description            : Intel(R) Wi-Fi 6E AX211 160MHz
    State                  : connected
    SSID                   : Telia-697EDD-Greitas
    BSSID                  : aa:bb:cc:dd:ee:ff
    Radio type             : 802.11ac
    Band                   : 5 GHz
    Channel                : 64
    Receive rate (Mbps)    : 585
    Transmit rate (Mbps)   : 520
    Signal                 : 78%
";
        let info = parse_netsh_wifi(sample);
        assert!(info.available);
        assert!(info.connected);
        assert_eq!(info.ssid.as_deref(), Some("Telia-697EDD-Greitas"));
        assert_eq!(info.bssid.as_deref(), Some("aa:bb:cc:dd:ee:ff"));
        assert_eq!(info.description.as_deref(), Some("Intel(R) Wi-Fi 6E AX211 160MHz"));
        assert_eq!(info.signal_percent, Some(78));
    }

    #[test]
    fn builds_and_parses_dns_a_record() {
        let q = build_dns_query("example.com", 0x1234);
        assert_eq!(&q[0..2], &[0x12, 0x34]);

        // Synthetic response echoing question + 1 compressed A answer (93.184.216.34)
        let mut resp = q.clone();
        resp[2] = 0x81; // QR=1, RD=1
        resp[3] = 0x80; // RA=1, RCODE=0
        resp[6] = 0x00;
        resp[7] = 0x01; // ANCOUNT=1
        resp.extend_from_slice(&[0xC0, 0x0C]); // ptr to QNAME
        resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // TYPE=A, CLASS=IN
        resp.extend_from_slice(&[0x00, 0x00, 0x01, 0x2C]); // TTL=300
        resp.extend_from_slice(&[0x00, 0x04, 93, 184, 216, 34]); // RDATA
        assert_eq!(parse_dns_first_a(&resp, 0x1234).as_deref(), Some("93.184.216.34"));
    }

    #[test]
    fn parses_64bit_adapter_stats_json() {
        let json = r#"[{"name":"Wi-Fi","desc":"Intel(R) Wi-Fi 6E AX211","rx_bytes":9876543210,"tx_bytes":1234567890,"rx_discards":3,"tx_discards":1,"rx_errors":2,"tx_errors":0}]"#;
        let stats = parse_ps_adapter_stats(json, Some("AX211")).expect("should parse");
        assert!(stats.is_64bit);
        assert_eq!(stats.adapter_name.as_deref(), Some("Wi-Fi"));
        assert_eq!(stats.rx_bytes, 9_876_543_210);
        assert_eq!(stats.rx_discards, 3);
        assert_eq!(stats.rx_errors, 2);
    }

    #[test]
    fn parses_traceroute_hops() {
        let sample = "
Tracing route to 1.1.1.1 over a maximum of 6 hops

  1     3 ms     2 ms     2 ms  192.168.1.254
  2     9 ms    10 ms     8 ms  10.20.30.1
  3     *        *        *     Request timed out.

Trace complete.
";
        let hops = parse_traceroute_hops(sample);
        assert_eq!(hops.len(), 3);
        assert!(hops[0].contains("192.168.1.254"));
    }

    #[test]
    fn parses_http_status_lines() {
        assert_eq!(parse_http_status_code("HTTP/1.1 204 No Content\r\n"), Some(204));
        assert_eq!(parse_http_status_code("HTTP/1.0 200 OK\r\n"), Some(200));
        assert_eq!(parse_http_status_code("HTTP/1.1 302 Found\r\n"), Some(302));
        assert_eq!(parse_http_status_code("not http"), None);
    }

    #[test]
    fn splits_http_url_host_port_path() {
        assert_eq!(
            split_http_url("http://cp.cloudflare.com/generate_204"),
            Some(("cp.cloudflare.com".to_string(), 80, "/generate_204".to_string()))
        );
        assert_eq!(
            split_http_url("http://127.0.0.1:8080/health"),
            Some(("127.0.0.1".to_string(), 8080, "/health".to_string()))
        );
        assert_eq!(
            split_http_url("http://example.com"),
            Some(("example.com".to_string(), 80, "/".to_string()))
        );
    }
}

/// Performs a pure-Rust HTTP/1.1 `HEAD` connectivity check with zero external TLS/curl deps.
pub fn check_http_probe(label: &str, url: &str) -> HttpResult {
    let Some((host, port, path)) = split_http_url(url) else {
        return HttpResult {
            label: label.to_string(),
            url: url.to_string(),
            status_code: None,
            latency_ms: None,
            success: false,
            error: Some("Unsupported URL (expected http://...)".to_string()),
        };
    };

    let start = Instant::now();
    let timeout = Duration::from_secs(3);

    let addr_res = format!("{host}:{port}").to_socket_addrs();
    let mut addrs = match addr_res {
        Ok(it) => it,
        Err(e) => {
            return HttpResult {
                label: label.to_string(),
                url: url.to_string(),
                status_code: None,
                latency_ms: None,
                success: false,
                error: Some(format!("Resolve failed: {e}")),
            };
        }
    };

    let Some(sock_addr) = addrs.next() else {
        return HttpResult {
            label: label.to_string(),
            url: url.to_string(),
            status_code: None,
            latency_ms: None,
            success: false,
            error: Some("No address resolved".to_string()),
        };
    };

    let mut stream = match TcpStream::connect_timeout(&sock_addr, timeout) {
        Ok(s) => s,
        Err(e) => {
            return HttpResult {
                label: label.to_string(),
                url: url.to_string(),
                status_code: None,
                latency_ms: None,
                success: false,
                error: Some(format!("Connect failed: {e}")),
            };
        }
    };

    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let req = format!(
        "HEAD {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: NetMonitor\r\nConnection: close\r\n\r\n"
    );
    if let Err(e) = stream.write_all(req.as_bytes()) {
        return HttpResult {
            label: label.to_string(),
            url: url.to_string(),
            status_code: None,
            latency_ms: None,
            success: false,
            error: Some(format!("Write failed: {e}")),
        };
    }

    let mut buf = [0u8; 256];
    match stream.read(&mut buf) {
        Ok(n) if n > 0 => {
            let latency_ms = start.elapsed().as_secs_f32() * 1000.0;
            let text = String::from_utf8_lossy(&buf[..n]);
            let code = parse_http_status_code(&text);
            let ok = matches!(code, Some(200..=399));
            HttpResult {
                label: label.to_string(),
                url: url.to_string(),
                status_code: code,
                latency_ms: Some(latency_ms),
                success: ok,
                error: if ok {
                    None
                } else {
                    Some(format!("Unexpected HTTP status {:?}", code))
                },
            }
        }
        Ok(_) => HttpResult {
            label: label.to_string(),
            url: url.to_string(),
            status_code: None,
            latency_ms: None,
            success: false,
            error: Some("Empty HTTP response".to_string()),
        },
        Err(e) => HttpResult {
            label: label.to_string(),
            url: url.to_string(),
            status_code: None,
            latency_ms: None,
            success: false,
            error: Some(format!("Read failed: {e}")),
        },
    }
}

/// Optional dual-stack IPv6 burst ping check (inspired by `netpulse`).
pub fn ping_host_v6_burst(label: &str, target: &str, count: u32) -> PingResult {
    let count_str = count.to_string();
    let result = hidden_command("ping")
        .args(["-6", "-n", &count_str, "-w", "1000", target])
        .output();

    match result {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stdout);
            let mut res = parse_ping_burst(label, target, false, count, &text);
            res.ip_version = Some(6);
            res
        }
        Err(e) => PingResult {
            label: label.to_string(),
            target: target.to_string(),
            is_gateway: false,
            latency_ms: None,
            min_ms: None,
            max_ms: None,
            jitter_ms: None,
            sent: count,
            received: 0,
            loss_pct: 100.0,
            ip_version: Some(6),
            success: false,
            error: Some(e.to_string()),
        },
    }
}

pub fn split_http_url(url: &str) -> Option<(String, u16, String)> {
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = match authority.rfind(':') {
        Some(idx) if authority[idx + 1..].chars().all(|c| c.is_ascii_digit()) => {
            let p = authority[idx + 1..].parse::<u16>().ok()?;
            (authority[..idx].to_string(), p)
        }
        _ => (authority.to_string(), 80),
    };
    if host.is_empty() {
        return None;
    }
    Some((host, port, path))
}

pub fn parse_http_status_code(response: &str) -> Option<u16> {
    let first_line = response.lines().next()?;
    let mut parts = first_line.split_whitespace();
    let proto = parts.next()?;
    if !proto.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}
