use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PingResult {
    pub label: String,
    pub target: String,
    pub is_gateway: bool,
    pub latency_ms: Option<f32>,
    #[serde(default)]
    pub min_ms: Option<f32>,
    #[serde(default)]
    pub max_ms: Option<f32>,
    #[serde(default)]
    pub jitter_ms: Option<f32>,
    #[serde(default)]
    pub sent: u32,
    #[serde(default)]
    pub received: u32,
    #[serde(default)]
    pub loss_pct: f32,
    #[serde(default)]
    pub ip_version: Option<u8>,
    pub success: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpResult {
    pub label: String,
    pub url: String,
    pub status_code: Option<u16>,
    pub latency_ms: Option<f32>,
    pub success: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsResult {
    pub domain: String,
    #[serde(default)]
    pub resolver: Option<String>,
    #[serde(default)]
    pub uncached: bool,
    pub latency_ms: Option<f32>,
    pub success: bool,
    pub resolved_ip: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WifiInfo {
    pub available: bool,
    pub connected: bool,
    pub state: String,
    pub ssid: Option<String>,
    #[serde(default)]
    pub bssid: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    pub signal_percent: Option<u32>,
    pub radio_type: Option<String>,
    pub band: Option<String>,
    pub channel: Option<String>,
    pub rx_rate_mbps: Option<f32>,
    pub tx_rate_mbps: Option<f32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InterfaceStats {
    #[serde(default)]
    pub adapter_name: Option<String>,
    #[serde(default)]
    pub is_64bit: bool,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_discards: u64,
    pub tx_discards: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub delta_discards: u64,
    pub delta_errors: u64,
    #[serde(default)]
    pub rx_mbps: Option<f32>,
    #[serde(default)]
    pub tx_mbps: Option<f32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OverallStatus {
    Healthy,
    Degraded,
    Offline,
}

impl OverallStatus {
    pub fn label(self) -> &'static str {
        match self {
            OverallStatus::Healthy => "Healthy",
            OverallStatus::Degraded => "Degraded",
            OverallStatus::Offline => "Offline",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthSnapshot {
    pub timestamp: DateTime<Local>,
    pub status: OverallStatus,
    pub pings: Vec<PingResult>,
    pub dns: Vec<DnsResult>,
    #[serde(default)]
    pub http: Vec<HttpResult>,
    pub wifi: WifiInfo,
    pub interface: InterfaceStats,
    pub notes: Vec<String>,
}

impl HealthSnapshot {
    pub fn avg_external_ping_ms(&self) -> Option<f32> {
        let vals: Vec<f32> = self
            .pings
            .iter()
            .filter(|p| !p.is_gateway)
            .filter_map(|p| p.latency_ms)
            .collect();
        if vals.is_empty() {
            None
        } else {
            Some(vals.iter().sum::<f32>() / vals.len() as f32)
        }
    }

    pub fn avg_external_jitter_ms(&self) -> Option<f32> {
        let vals: Vec<f32> = self
            .pings
            .iter()
            .filter(|p| !p.is_gateway)
            .filter_map(|p| p.jitter_ms)
            .collect();
        if vals.is_empty() {
            None
        } else {
            Some(vals.iter().sum::<f32>() / vals.len() as f32)
        }
    }

    pub fn avg_dns_ms(&self) -> Option<f32> {
        let vals: Vec<f32> = self.dns.iter().filter_map(|d| d.latency_ms).collect();
        if vals.is_empty() {
            None
        } else {
            Some(vals.iter().sum::<f32>() / vals.len() as f32)
        }
    }

    pub fn avg_uncached_dns_ms(&self) -> Option<f32> {
        let vals: Vec<f32> = self
            .dns
            .iter()
            .filter(|d| d.uncached)
            .filter_map(|d| d.latency_ms)
            .collect();
        if vals.is_empty() {
            None
        } else {
            Some(vals.iter().sum::<f32>() / vals.len() as f32)
        }
    }

    pub fn gateway_ping(&self) -> Option<&PingResult> {
        self.pings.iter().find(|p| p.is_gateway)
    }

    pub fn external_loss_pct(&self) -> f32 {
        let ext: Vec<&PingResult> = self.pings.iter().filter(|p| !p.is_gateway).collect();
        if ext.is_empty() {
            return 0.0;
        }
        // Use burst packet counts when available, fallback to target success rate
        let sent_sum: u32 = ext.iter().map(|p| p.sent).sum();
        if sent_sum > 0 {
            let recv_sum: u32 = ext.iter().map(|p| p.received).sum();
            ((sent_sum.saturating_sub(recv_sum)) as f32 / sent_sum as f32) * 100.0
        } else {
            let failed = ext.iter().filter(|p| !p.success).count();
            (failed as f32 / ext.len() as f32) * 100.0
        }
    }

    pub fn dns_failed_count(&self) -> usize {
        self.dns.iter().filter(|d| !d.success).count()
    }

    pub fn http_failed_count(&self) -> usize {
        self.http.iter().filter(|h| !h.success).count()
    }

    pub fn avg_http_ms(&self) -> Option<f32> {
        let vals: Vec<f32> = self.http.iter().filter_map(|h| h.latency_ms).collect();
        if vals.is_empty() {
            None
        } else {
            Some(vals.iter().sum::<f32>() / vals.len() as f32)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Warning => "WARN",
            Severity::Critical => "CRIT",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Incident {
    pub timestamp: DateTime<Local>,
    pub severity: Severity,
    pub category: String,
    pub summary: String,
    pub hint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SystemLogEntry {
    pub timestamp: String,
    pub source: String,
    pub level: String,
    pub event_id: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TracerouteReport {
    pub timestamp: DateTime<Local>,
    pub target: String,
    pub reason: String,
    pub hops: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Overview,
    Incidents,
    SystemLogs,
    History,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncidentFilter {
    All,
    Critical,
    Warnings,
}
