//! Lightweight pure-Rust client/server network throughput & latency test (inspired by `netbeat`).
//!
//! Uses a simple framed TCP protocol with zero external dependencies:
//! - `CMD_PING` (`0x01`): echoes 1 byte to measure TCP round-trip latency.
//! - `CMD_UPLOAD` (`0x02`): client sends length-prefixed chunks until `0`, server replies with
//!   `received_bytes (u64 BE) + elapsed_us (u64 BE)`.
//! - `CMD_DOWNLOAD` (`0x03`) + `duration_ms (u32 BE)`: server streams length-prefixed chunks for
//!   `duration_ms`, ending with a `0` sentinel.

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const CMD_PING: u8 = 0x01;
const CMD_UPLOAD: u8 = 0x02;
const CMD_DOWNLOAD: u8 = 0x03;
const CHUNK_SIZE: usize = 64 * 1024;
const DEFAULT_PING_COUNT: usize = 5;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpeedtestResult {
    pub target: String,
    pub ping_count: usize,
    pub ping_min_ms: f64,
    pub ping_avg_ms: f64,
    pub ping_max_ms: f64,
    pub ping_jitter_ms: f64,
    pub download_mbps: f64,
    pub download_bytes: u64,
    pub download_secs: f64,
    pub upload_mbps: f64,
    pub upload_bytes: u64,
    pub upload_secs: f64,
}

/// Runs a TCP speedtest server bound to `bind_addr` (e.g. `"0.0.0.0:9876"`).
pub async fn run_server(bind_addr: &str) -> Result<(), String> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| format!("Failed to bind speedtest server on '{bind_addr}': {e}"))?;
    println!("NetMonitor speedtest server listening on {bind_addr}. Press Ctrl+C to stop.");

    loop {
        let (stream, peer) = listener
            .accept()
            .await
            .map_err(|e| format!("Accept error: {e}"))?;
        let _ = stream.set_nodelay(true);
        tokio::spawn(async move {
            if let Err(err) = handle_client(stream).await {
                eprintln!("Client {peer} error: {err}");
            }
        });
    }
}

async fn handle_client(mut stream: TcpStream) -> Result<(), String> {
    let mut cmd_buf = [0u8; 1];
    let payload = vec![0xA5u8; CHUNK_SIZE];
    let mut read_buf = vec![0u8; CHUNK_SIZE];

    loop {
        match stream.read_exact(&mut cmd_buf).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(format!("read cmd: {e}")),
        }

        match cmd_buf[0] {
            CMD_PING => {
                stream
                    .write_all(&[CMD_PING])
                    .await
                    .map_err(|e| format!("write ping: {e}"))?;
            }
            CMD_UPLOAD => {
                let start = Instant::now();
                let mut total: u64 = 0;
                loop {
                    let len = stream
                        .read_u32()
                        .await
                        .map_err(|e| format!("read upload len: {e}"))? as usize;
                    if len == 0 {
                        break;
                    }
                    let mut remaining = len;
                    while remaining > 0 {
                        let to_read = remaining.min(read_buf.len());
                        stream
                            .read_exact(&mut read_buf[..to_read])
                            .await
                            .map_err(|e| format!("read upload body: {e}"))?;
                        remaining -= to_read;
                        total += to_read as u64;
                    }
                }
                let elapsed_us = start.elapsed().as_micros() as u64;
                stream
                    .write_u64(total)
                    .await
                    .map_err(|e| format!("write upload total: {e}"))?;
                stream
                    .write_u64(elapsed_us.max(1))
                    .await
                    .map_err(|e| format!("write upload elapsed: {e}"))?;
            }
            CMD_DOWNLOAD => {
                let duration_ms = stream
                    .read_u32()
                    .await
                    .map_err(|e| format!("read download duration: {e}"))?
                    .clamp(100, 60_000);
                let deadline = Instant::now() + Duration::from_millis(duration_ms as u64);
                while Instant::now() < deadline {
                    stream
                        .write_u32(payload.len() as u32)
                        .await
                        .map_err(|e| format!("write download len: {e}"))?;
                    stream
                        .write_all(&payload)
                        .await
                        .map_err(|e| format!("write download body: {e}"))?;
                }
                stream
                    .write_u32(0)
                    .await
                    .map_err(|e| format!("write download end: {e}"))?;
            }
            other => return Err(format!("unknown opcode: {other:#x}")),
        }
    }
}

/// Runs ping + download + upload benchmark against a running `netmonitor-cli serve` instance.
pub async fn run_client(target: &str, duration: Duration) -> Result<SpeedtestResult, String> {
    let mut stream = TcpStream::connect(target)
        .await
        .map_err(|e| format!("Failed to connect to '{target}': {e}"))?;
    let _ = stream.set_nodelay(true);

    // 1. Latency ping burst
    let mut rtts = Vec::with_capacity(DEFAULT_PING_COUNT);
    let mut pong = [0u8; 1];
    for _ in 0..DEFAULT_PING_COUNT {
        let start = Instant::now();
        stream
            .write_all(&[CMD_PING])
            .await
            .map_err(|e| format!("ping write: {e}"))?;
        stream
            .read_exact(&mut pong)
            .await
            .map_err(|e| format!("ping read: {e}"))?;
        rtts.push(start.elapsed().as_secs_f64() * 1000.0);
    }

    let ping_min_ms = rtts.iter().copied().fold(f64::INFINITY, f64::min);
    let ping_max_ms = rtts.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let ping_avg_ms = rtts.iter().sum::<f64>() / rtts.len() as f64;
    let ping_jitter_ms = if rtts.len() >= 2 {
        let diffs: f64 = rtts.windows(2).map(|w| (w[1] - w[0]).abs()).sum();
        diffs / (rtts.len() - 1) as f64
    } else {
        0.0
    };

    let duration_ms = duration.as_millis().clamp(100, 60_000) as u32;

    // 2. Download test (server -> client)
    stream
        .write_all(&[CMD_DOWNLOAD])
        .await
        .map_err(|e| format!("download cmd: {e}"))?;
    stream
        .write_u32(duration_ms)
        .await
        .map_err(|e| format!("download duration: {e}"))?;

    let dl_start = Instant::now();
    let mut dl_bytes: u64 = 0;
    let mut buf = vec![0u8; CHUNK_SIZE];
    loop {
        let len = stream
            .read_u32()
            .await
            .map_err(|e| format!("download len: {e}"))? as usize;
        if len == 0 {
            break;
        }
        let mut remaining = len;
        while remaining > 0 {
            let to_read = remaining.min(buf.len());
            stream
                .read_exact(&mut buf[..to_read])
                .await
                .map_err(|e| format!("download body: {e}"))?;
            remaining -= to_read;
            dl_bytes += to_read as u64;
        }
    }
    let dl_secs = dl_start.elapsed().as_secs_f64().max(1e-6);
    let download_mbps = (dl_bytes as f64 * 8.0) / dl_secs / 1_000_000.0;

    // 3. Upload test (client -> server)
    stream
        .write_all(&[CMD_UPLOAD])
        .await
        .map_err(|e| format!("upload cmd: {e}"))?;
    let payload = vec![0x5Au8; CHUNK_SIZE];
    let ul_deadline = Instant::now() + Duration::from_millis(duration_ms as u64);
    let mut ul_sent: u64 = 0;
    while Instant::now() < ul_deadline {
        stream
            .write_u32(payload.len() as u32)
            .await
            .map_err(|e| format!("upload len: {e}"))?;
        stream
            .write_all(&payload)
            .await
            .map_err(|e| format!("upload body: {e}"))?;
        ul_sent += payload.len() as u64;
    }
    stream
        .write_u32(0)
        .await
        .map_err(|e| format!("upload end: {e}"))?;

    let server_bytes = stream
        .read_u64()
        .await
        .map_err(|e| format!("upload recv bytes: {e}"))?;
    let server_elapsed_us = stream
        .read_u64()
        .await
        .map_err(|e| format!("upload recv elapsed: {e}"))?;

    let ul_secs = (server_elapsed_us as f64 / 1_000_000.0).max(1e-6);
    let ul_bytes = server_bytes.max(ul_sent);
    let upload_mbps = (ul_bytes as f64 * 8.0) / ul_secs / 1_000_000.0;

    Ok(SpeedtestResult {
        target: target.to_string(),
        ping_count: rtts.len(),
        ping_min_ms,
        ping_avg_ms,
        ping_max_ms,
        ping_jitter_ms,
        download_mbps,
        download_bytes: dl_bytes,
        download_secs: dl_secs,
        upload_mbps,
        upload_bytes: ul_bytes,
        upload_secs: ul_secs,
    })
}

pub fn format_speedtest_text(res: &SpeedtestResult) -> String {
    format!(
        "Speedtest -> {}\n  Ping ({}x) : avg {:.2} ms  (min {:.2} / max {:.2} / jitter {:.2} ms)\n  Download  : {:.2} Mbps  ({:.2} MB in {:.2}s)\n  Upload    : {:.2} Mbps  ({:.2} MB in {:.2}s)\n",
        res.target,
        res.ping_count,
        res.ping_avg_ms,
        res.ping_min_ms,
        res.ping_max_ms,
        res.ping_jitter_ms,
        res.download_mbps,
        res.download_bytes as f64 / 1_000_000.0,
        res.download_secs,
        res.upload_mbps,
        res.upload_bytes as f64 / 1_000_000.0,
        res.upload_secs,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn loopback_speedtest_measures_ping_download_upload() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr").to_string();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let _ = stream.set_nodelay(true);
            handle_client(stream).await.expect("handle_client");
        });

        let res = run_client(&addr, Duration::from_millis(200))
            .await
            .expect("client ok");
        assert_eq!(res.ping_count, DEFAULT_PING_COUNT);
        assert!(res.ping_avg_ms >= 0.0);
        assert!(res.download_bytes > 0);
        assert!(res.download_mbps > 0.0);
        assert!(res.upload_bytes > 0);
        assert!(res.upload_mbps > 0.0);

        let text = format_speedtest_text(&res);
        assert!(text.contains("Download"));
        assert!(text.contains("Upload"));

        server.await.expect("server task");
    }
}
