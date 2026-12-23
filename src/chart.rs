use std::f32::consts::{FRAC_PI_2, PI};

use iced::mouse;
use iced::widget::canvas::{self, Action, Frame, Geometry, Path, Stroke, Text};
use iced::{Color, Point, Rectangle, Renderer, Size, Theme};

use crate::models::{HealthSnapshot, OverallStatus};
use crate::theme::{AMBER, BG_ELEVATED, BG_VOID, BORDER_HAIRLINE, CORAL, CYAN, EMERALD, MONO, TEXT_ICE, TEXT_MIST, TEXT_SOFT, VIOLET};

pub const COLOR_CF: Color = CYAN;
pub const COLOR_GOOGLE: Color = EMERALD;
pub const COLOR_QUAD9: Color = VIOLET;
pub const COLOR_GW: Color = AMBER;
pub const COLOR_OFFLINE_BAND: Color = Color::from_rgba(1.0, 0.329, 0.408, 0.22);

/// Computes a 0..=100 link quality score from the latest snapshot.
pub fn compute_health_score(snap: Option<&HealthSnapshot>) -> u32 {
    let Some(s) = snap else {
        return 0;
    };
    if s.status == OverallStatus::Offline {
        return 0;
    }

    let mut score: f32 = 100.0;

    // External packet loss penalty (up to 45 pts)
    score -= (s.external_loss_pct() / 100.0) * 45.0;

    // Gateway failure penalty
    if s.gateway_ping().map(|p| p.success) == Some(false) {
        score -= 20.0;
    }

    // Latency penalty (> 35ms starts deducting softly)
    if let Some(ms) = s.avg_external_ping_ms() {
        if ms > 35.0 {
            score -= ((ms - 35.0) / 180.0 * 25.0).min(25.0);
        }
    }

    // DNS failures / slowness
    let dns_fail = s.dns_failed_count();
    score -= (dns_fail as f32) * 12.0;
    if let Some(dns_ms) = s.avg_dns_ms() {
        if dns_ms > 120.0 {
            score -= ((dns_ms - 120.0) / 400.0 * 10.0).min(10.0);
        }
    }

    // Wi-Fi signal penalty when below 75%
    if s.wifi.available && s.wifi.connected {
        if let Some(sig) = s.wifi.signal_percent {
            if sig < 75 {
                score -= ((75 - sig) as f32 * 0.45).min(25.0);
            }
        }
    } else if s.wifi.available && !s.wifi.connected {
        score -= 30.0;
    }

    // Interface packet errors / discards delta
    let delta = s.interface.delta_errors + s.interface.delta_discards;
    if delta > 0 {
        score -= (delta as f32 * 4.0).min(20.0);
    }

    score.clamp(0.0, 100.0).round() as u32
}

pub fn score_color(score: u32, has_data: bool) -> Color {
    if !has_data {
        TEXT_MIST
    } else if score >= 80 {
        EMERALD
    } else if score >= 50 {
        AMBER
    } else {
        CORAL
    }
}

/// Radial instrument gauge displaying the composite link health score (0-100).
pub struct HealthGauge {
    pub score: u32,
    pub has_data: bool,
    pub label: String,
    pub paused: bool,
}

impl<Message> canvas::Program<Message> for HealthGauge {
    type State = ();

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let center = Point::new(bounds.width * 0.5, bounds.height * 0.5);
        let radius = (bounds.width.min(bounds.height) * 0.5 - 12.0).max(20.0);

        let accent = if self.paused {
            TEXT_MIST
        } else {
            score_color(self.score, self.has_data)
        };

        // Soft inner dial backdrop
        let inner = Path::circle(center, radius - 9.0);
        frame.fill(&inner, Color::from_rgba(accent.r, accent.g, accent.b, 0.04));

        // Subtle outer tick marks (240 degree sweep)
        let start_angle = FRAC_PI_2 + PI * 0.30; // 144°
        let sweep = PI * 1.40; // 252°
        let ticks = 28;
        for i in 0..=ticks {
            let frac = i as f32 / ticks as f32;
            let ang = start_angle + sweep * frac;
            let major = i % 7 == 0;
            let r_in = radius + (if major { 2.0 } else { 4.5 });
            let r_out = radius + 8.5;
            let p1 = Point::new(center.x + ang.cos() * r_in, center.y + ang.sin() * r_in);
            let p2 = Point::new(center.x + ang.cos() * r_out, center.y + ang.sin() * r_out);
            let tick_line = Path::line(p1, p2);
            let filled = self.has_data && frac <= (self.score as f32 / 100.0);
            frame.stroke(
                &tick_line,
                Stroke::default()
                    .with_color(if filled {
                        Color { a: 0.55, ..accent }
                    } else {
                        Color::from_rgba(1.0, 1.0, 1.0, 0.08)
                    })
                    .with_width(if major { 1.6 } else { 1.0 }),
            );
        }

        // Background track arc
        let track = build_arc_path(center, radius - 3.0, start_angle, start_angle + sweep, 48);
        frame.stroke(
            &track,
            Stroke::default()
                .with_color(Color::from_rgba(1.0, 1.0, 1.0, 0.07))
                .with_width(7.0)
                .with_line_cap(canvas::LineCap::Round),
        );

        // Active score arc + subtle glow
        if self.has_data && self.score > 0 {
            let end_angle = start_angle + sweep * (self.score as f32 / 100.0).clamp(0.01, 1.0);
            let active_arc = build_arc_path(center, radius - 3.0, start_angle, end_angle, 48);
            frame.stroke(
                &active_arc,
                Stroke::default()
                    .with_color(Color { a: 0.20, ..accent })
                    .with_width(14.0)
                    .with_line_cap(canvas::LineCap::Round),
            );
            frame.stroke(
                &active_arc,
                Stroke::default()
                    .with_color(accent)
                    .with_width(7.0)
                    .with_line_cap(canvas::LineCap::Round),
            );

            // End beacon dot
            let tip = Point::new(
                center.x + end_angle.cos() * (radius - 3.0),
                center.y + end_angle.sin() * (radius - 3.0),
            );
            frame.fill(&Path::circle(tip, 4.0), TEXT_ICE);
        }

        // Score text
        let score_str = if self.has_data {
            format!("{}", self.score)
        } else {
            "—".to_string()
        };
        frame.fill_text(Text {
            content: score_str,
            position: Point::new(center.x, center.y - 6.0),
            color: TEXT_ICE,
            size: 32.0.into(),
            font: MONO,
            align_x: iced::alignment::Horizontal::Center.into(),
            align_y: iced::alignment::Vertical::Center.into(),
            ..Text::default()
        });

        frame.fill_text(Text {
            content: self.label.to_uppercase(),
            position: Point::new(center.x, center.y + 18.0),
            color: accent,
            size: 10.0.into(),
            font: MONO,
            align_x: iced::alignment::Horizontal::Center.into(),
            align_y: iced::alignment::Vertical::Center.into(),
            ..Text::default()
        });

        frame.fill_text(Text {
            content: "LINK SCORE".to_string(),
            position: Point::new(center.x, center.y + radius - 6.0),
            color: TEXT_MIST,
            size: 9.0.into(),
            font: MONO,
            align_x: iced::alignment::Horizontal::Center.into(),
            align_y: iced::alignment::Vertical::Center.into(),
            ..Text::default()
        });

        vec![frame.into_geometry()]
    }
}

fn build_arc_path(center: Point, radius: f32, start: f32, end: f32, steps: usize) -> Path {
    Path::new(|b| {
        for i in 0..=steps {
            let t = i as f32 / steps as f32;
            let a = start + (end - start) * t;
            let p = Point::new(center.x + a.cos() * radius, center.y + a.sin() * radius);
            if i == 0 {
                b.move_to(p);
            } else {
                b.line_to(p);
            }
        }
    })
}

/// Compact inline sparkline with subtle filled area and glowing endpoint dot.
pub struct Sparkline {
    pub values: Vec<Option<f32>>,
    pub color: Color,
    pub max_floor: f32,
}

impl<Message> canvas::Program<Message> for Sparkline {
    type State = ();

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        if self.values.len() < 2 {
            // Subtle baseline
            let y = bounds.height * 0.7;
            frame.stroke(
                &Path::line(Point::new(0.0, y), Point::new(bounds.width, y)),
                Stroke::default()
                    .with_color(Color::from_rgba(1.0, 1.0, 1.0, 0.06))
                    .with_width(1.0),
            );
            return vec![frame.into_geometry()];
        }

        let max_v = self
            .values
            .iter()
            .filter_map(|v| *v)
            .fold(self.max_floor, f32::max)
            * 1.1;
        let pad_y = 3.0;
        let h = (bounds.height - pad_y * 2.0).max(4.0);
        let step_x = bounds.width / (self.values.len() - 1) as f32;

        let mut pts: Vec<Point> = Vec::new();
        for (i, v) in self.values.iter().enumerate() {
            if let Some(val) = v {
                let x = i as f32 * step_x;
                let y = pad_y + h * (1.0 - (val / max_v).clamp(0.0, 1.0));
                pts.push(Point::new(x, y));
            }
        }

        if pts.len() >= 2 {
            let area = Path::new(|b| {
                b.move_to(Point::new(pts[0].x, bounds.height));
                for p in &pts {
                    b.line_to(*p);
                }
                b.line_to(Point::new(pts[pts.len() - 1].x, bounds.height));
                b.close();
            });
            frame.fill(&area, Color { a: 0.14, ..self.color });

            let line = Path::new(|b| {
                b.move_to(pts[0]);
                for p in &pts[1..] {
                    b.line_to(*p);
                }
            });
            frame.stroke(
                &line,
                Stroke::default()
                    .with_color(self.color)
                    .with_width(1.8)
                    .with_line_join(canvas::LineJoin::Round)
                    .with_line_cap(canvas::LineCap::Round),
            );
        }

        if let Some(last) = pts.last() {
            frame.fill(&Path::circle(*last, 4.5), Color { a: 0.25, ..self.color });
            frame.fill(&Path::circle(*last, 2.3), self.color);
        }

        vec![frame.into_geometry()]
    }
}

/// Status-page style timeline strip showing recent probe slots.
pub struct UptimeStrip<'a> {
    pub snapshots: &'a [HealthSnapshot],
    pub slots: usize,
}

impl<'a, Message> canvas::Program<Message> for UptimeStrip<'a> {
    type State = ();

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let gap = 2.0;
        let count = self.slots.max(1);
        let bar_w = ((bounds.width - gap * (count as f32 - 1.0)) / count as f32).max(2.0);

        let window: &[HealthSnapshot] = if self.snapshots.len() > count {
            &self.snapshots[self.snapshots.len() - count..]
        } else {
            self.snapshots
        };
        let empty_slots = count.saturating_sub(window.len());

        for i in 0..count {
            let x = i as f32 * (bar_w + gap);
            let color = if i < empty_slots {
                Color::from_rgba(1.0, 1.0, 1.0, 0.05)
            } else {
                match window[i - empty_slots].status {
                    OverallStatus::Healthy => EMERALD,
                    OverallStatus::Degraded => AMBER,
                    OverallStatus::Offline => CORAL,
                }
            };
            frame.fill_rectangle(
                Point::new(x, 1.0),
                Size::new(bar_w, (bounds.height - 2.0).max(2.0)),
                color,
            );
        }

        vec![frame.into_geometry()]
    }
}

/// Horizontal inline bar used in the targets matrix.
pub struct LatencyBar {
    pub value: Option<f32>,
    pub max_val: f32,
    pub color: Color,
}

impl<Message> canvas::Program<Message> for LatencyBar {
    type State = ();

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let h = 5.0;
        let y = (bounds.height - h) * 0.5;
        frame.fill_rectangle(
            Point::new(0.0, y),
            Size::new(bounds.width, h),
            Color::from_rgba(1.0, 1.0, 1.0, 0.06),
        );
        if let Some(v) = self.value {
            let frac = (v / self.max_val.max(1.0)).clamp(0.04, 1.0);
            frame.fill_rectangle(
                Point::new(0.0, y),
                Size::new(bounds.width * frac, h),
                self.color,
            );
        }
        vec![frame.into_geometry()]
    }
}

/// Interactive multi-series latency chart with area fill, threshold line,
/// live beacon dots, and hover crosshair tooltip.
pub struct LatencyChart<'a> {
    pub snapshots: &'a [HealthSnapshot],
}

#[derive(Default)]
pub struct ChartState {
    hovered_idx: Option<usize>,
}

impl<'a, Message> canvas::Program<Message> for LatencyChart<'a> {
    type State = ChartState;

    fn update(
        &self,
        state: &mut Self::State,
        event: &canvas::Event,
        bounds: Rectangle,
        cursor: mouse::Cursor,
    ) -> Option<Action<Message>> {
        let window_len = self.snapshots.len().min(80);
        if window_len < 2 {
            state.hovered_idx = None;
            return None;
        }

        let pad_left = 48.0;
        let pad_right = 18.0;
        let plot_w = (bounds.width - pad_left - pad_right).max(10.0);

        if let canvas::Event::Mouse(mouse::Event::CursorMoved { .. }) = event {
            let next = cursor.position_in(bounds).and_then(|pos| {
                if pos.x >= pad_left && pos.x <= pad_left + plot_w && pos.y >= 0.0 && pos.y <= bounds.height {
                    let frac = ((pos.x - pad_left) / plot_w).clamp(0.0, 1.0);
                    Some((frac * (window_len - 1) as f32).round() as usize)
                } else {
                    None
                }
            });
            if next != state.hovered_idx {
                state.hovered_idx = next;
                return Some(Action::request_redraw());
            }
        } else if let canvas::Event::Mouse(mouse::Event::CursorLeft) = event {
            if state.hovered_idx.take().is_some() {
                return Some(Action::request_redraw());
            }
        }
        None
    }

    fn draw(
        &self,
        state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());

        let pad_left = 48.0;
        let pad_right = 18.0;
        let pad_top = 16.0;
        let pad_bottom = 26.0;

        let plot_w = (bounds.width - pad_left - pad_right).max(10.0);
        let plot_h = (bounds.height - pad_top - pad_bottom).max(10.0);

        // Plot background
        frame.fill_rectangle(Point::ORIGIN, bounds.size(), BG_VOID);

        let window: &[HealthSnapshot] = if self.snapshots.len() > 80 {
            &self.snapshots[self.snapshots.len() - 80..]
        } else {
            self.snapshots
        };

        if window.len() < 2 {
            frame.fill_text(Text {
                content: "AWAITING SAMPLES…".to_string(),
                position: Point::new(bounds.width * 0.5, bounds.height * 0.5),
                color: TEXT_MIST,
                size: 12.0.into(),
                font: MONO,
                align_x: iced::alignment::Horizontal::Center.into(),
                align_y: iced::alignment::Vertical::Center.into(),
                ..Text::default()
            });
            return vec![frame.into_geometry()];
        }

        // Y-axis max
        let mut max_ms: f32 = 40.0;
        for snap in window {
            for p in &snap.pings {
                if let Some(ms) = p.latency_ms {
                    if ms > max_ms {
                        max_ms = ms;
                    }
                }
            }
        }
        let y_max = ((max_ms * 1.18) / 20.0).ceil() * 20.0;

        // Horizontal gridlines
        let grid_color = Color::from_rgba(1.0, 1.0, 1.0, 0.05);
        for i in 0..=4 {
            let frac = i as f32 / 4.0;
            let y = pad_top + plot_h * (1.0 - frac);
            frame.stroke(
                &Path::line(Point::new(pad_left, y), Point::new(pad_left + plot_w, y)),
                Stroke::default().with_color(grid_color).with_width(1.0),
            );
            let val = (y_max * frac).round() as i32;
            frame.fill_text(Text {
                content: format!("{val}"),
                position: Point::new(pad_left - 8.0, y),
                color: TEXT_MIST,
                size: 10.0.into(),
                font: MONO,
                align_x: iced::alignment::Horizontal::Right.into(),
                align_y: iced::alignment::Vertical::Center.into(),
                ..Text::default()
            });
        }

        // High-latency threshold line (150 ms) when inside scale
        if y_max >= 160.0 {
            let y = pad_top + plot_h * (1.0 - 150.0 / y_max);
            let mut x = pad_left;
            while x < pad_left + plot_w {
                let end = (x + 5.0).min(pad_left + plot_w);
                frame.stroke(
                    &Path::line(Point::new(x, y), Point::new(end, y)),
                    Stroke::default()
                        .with_color(Color { a: 0.35, ..AMBER })
                        .with_width(1.0),
                );
                x += 9.0;
            }
            frame.fill_text(Text {
                content: "150ms spike".to_string(),
                position: Point::new(pad_left + 4.0, y - 8.0),
                color: Color { a: 0.65, ..AMBER },
                size: 9.0.into(),
                font: MONO,
                ..Text::default()
            });
        }

        let step_x = plot_w / (window.len() - 1) as f32;

        // Offline vertical bands
        for (i, snap) in window.iter().enumerate() {
            if snap.status == OverallStatus::Offline {
                let x = pad_left + i as f32 * step_x;
                let w = step_x.max(4.0);
                frame.fill_rectangle(
                    Point::new(x - w * 0.5, pad_top),
                    Size::new(w, plot_h),
                    COLOR_OFFLINE_BAND,
                );
            }
        }

        // Translucent area fill for Cloudflare (1.1.1.1)
        let mut area_seg: Vec<Point> = Vec::new();
        for (i, snap) in window.iter().enumerate() {
            let val = snap
                .pings
                .iter()
                .find(|p| p.target == "1.1.1.1")
                .and_then(|p| p.latency_ms);
            if let Some(ms) = val {
                let x = pad_left + i as f32 * step_x;
                let y = pad_top + plot_h * (1.0 - (ms / y_max).clamp(0.0, 1.0));
                area_seg.push(Point::new(x, y));
            } else {
                flush_area(&mut frame, &area_seg, pad_top + plot_h, Color { a: 0.09, ..COLOR_CF });
                area_seg.clear();
            }
        }
        flush_area(&mut frame, &area_seg, pad_top + plot_h, Color { a: 0.09, ..COLOR_CF });

        // Draw series lines
        let series: [(&str, Color, f32); 4] = [
            ("Gateway", COLOR_GW, 1.8),
            ("9.9.9.9", COLOR_QUAD9, 1.8),
            ("8.8.8.8", COLOR_GOOGLE, 1.8),
            ("1.1.1.1", COLOR_CF, 2.2),
        ];

        for (target_key, color, width) in series {
            let mut segment: Vec<Point> = Vec::new();
            let mut last_pt: Option<Point> = None;
            for (i, snap) in window.iter().enumerate() {
                let ping = snap
                    .pings
                    .iter()
                    .find(|p| p.target == target_key || p.label == target_key);
                if let Some(ms) = ping.and_then(|p| p.latency_ms) {
                    let x = pad_left + i as f32 * step_x;
                    let y = pad_top + plot_h * (1.0 - (ms / y_max).clamp(0.0, 1.0));
                    let p = Point::new(x, y);
                    segment.push(p);
                    last_pt = Some(p);
                } else {
                    flush_segment(&mut frame, &segment, color, width);
                    segment.clear();
                }
            }
            flush_segment(&mut frame, &segment, color, width);

            // Live beacon dot on latest point
            if let Some(pt) = last_pt {
                frame.fill(&Path::circle(pt, 5.0), Color { a: 0.22, ..color });
                frame.fill(&Path::circle(pt, 2.5), color);
            }
        }

        // Hover crosshair + sleek tooltip readout
        if let Some(idx) = state.hovered_idx {
            if idx < window.len() {
                let snap = &window[idx];
                let hx = pad_left + idx as f32 * step_x;
                frame.stroke(
                    &Path::line(Point::new(hx, pad_top), Point::new(hx, pad_top + plot_h)),
                    Stroke::default()
                        .with_color(Color::from_rgba(1.0, 1.0, 1.0, 0.25))
                        .with_width(1.0),
                );

                // Highlight dots at hovered sample
                for (target_key, color, _) in series {
                    if let Some(ms) = snap
                        .pings
                        .iter()
                        .find(|p| p.target == target_key || p.label == target_key)
                        .and_then(|p| p.latency_ms)
                    {
                        let y = pad_top + plot_h * (1.0 - (ms / y_max).clamp(0.0, 1.0));
                        frame.fill(&Path::circle(Point::new(hx, y), 4.0), color);
                        frame.fill(&Path::circle(Point::new(hx, y), 2.0), BG_VOID);
                    }
                }

                // Tooltip card
                let tip_w = 152.0;
                let tip_h = 98.0;
                let tip_x = if hx + 12.0 + tip_w < bounds.width - pad_right {
                    hx + 12.0
                } else {
                    (hx - 12.0 - tip_w).max(pad_left)
                };
                let tip_y = pad_top + 6.0;

                frame.fill_rectangle(Point::new(tip_x, tip_y), Size::new(tip_w, tip_h), BG_ELEVATED);
                frame.stroke(
                    &Path::rectangle(Point::new(tip_x, tip_y), Size::new(tip_w, tip_h)),
                    Stroke::default().with_color(BORDER_HAIRLINE).with_width(1.0),
                );

                frame.fill_text(Text {
                    content: snap.timestamp.format("%H:%M:%S").to_string(),
                    position: Point::new(tip_x + 10.0, tip_y + 13.0),
                    color: TEXT_ICE,
                    size: 10.5.into(),
                    font: MONO,
                    align_y: iced::alignment::Vertical::Center.into(),
                    ..Text::default()
                });

                let gw_ms = fmt_tip_ms(snap.gateway_ping().and_then(|p| p.latency_ms));
                let cf_ms = fmt_tip_ms(snap.pings.iter().find(|p| p.target == "1.1.1.1").and_then(|p| p.latency_ms));
                let g_ms = fmt_tip_ms(snap.pings.iter().find(|p| p.target == "8.8.8.8").and_then(|p| p.latency_ms));
                let q_ms = fmt_tip_ms(snap.pings.iter().find(|p| p.target == "9.9.9.9").and_then(|p| p.latency_ms));
                let dns_ms = fmt_tip_ms(snap.avg_dns_ms());

                let rows = [
                    ("GW", gw_ms, COLOR_GW),
                    ("CF", cf_ms, COLOR_CF),
                    ("GG", g_ms, COLOR_GOOGLE),
                    ("Q9", q_ms, COLOR_QUAD9),
                    ("DNS", dns_ms, TEXT_SOFT),
                ];

                for (r_idx, (lbl, val, col)) in rows.iter().enumerate() {
                    let ry = tip_y + 30.0 + r_idx as f32 * 13.5;
                    frame.fill_text(Text {
                        content: (*lbl).to_string(),
                        position: Point::new(tip_x + 10.0, ry),
                        color: *col,
                        size: 9.5.into(),
                        font: MONO,
                        align_y: iced::alignment::Vertical::Center.into(),
                        ..Text::default()
                    });
                    frame.fill_text(Text {
                        content: val.clone(),
                        position: Point::new(tip_x + tip_w - 10.0, ry),
                        color: TEXT_ICE,
                        size: 9.5.into(),
                        font: MONO,
                        align_x: iced::alignment::Horizontal::Right.into(),
                        align_y: iced::alignment::Vertical::Center.into(),
                        ..Text::default()
                    });
                }
            }
        }

        // X-axis timestamps
        let indices = [0, window.len() / 2, window.len() - 1];
        for idx in indices {
            let x = pad_left + idx as f32 * step_x;
            let align = if idx == 0 {
                iced::alignment::Horizontal::Left
            } else if idx == window.len() - 1 {
                iced::alignment::Horizontal::Right
            } else {
                iced::alignment::Horizontal::Center
            };
            frame.fill_text(Text {
                content: window[idx].timestamp.format("%H:%M:%S").to_string(),
                position: Point::new(x, pad_top + plot_h + 14.0),
                color: TEXT_MIST,
                size: 10.0.into(),
                font: MONO,
                align_x: align.into(),
                align_y: iced::alignment::Vertical::Center.into(),
                ..Text::default()
            });
        }

        vec![frame.into_geometry()]
    }
}

fn fmt_tip_ms(val: Option<f32>) -> String {
    match val {
        Some(ms) if ms < 1.0 => "<1 ms".to_string(),
        Some(ms) => format!("{ms:.1} ms"),
        None => "timeout".to_string(),
    }
}

fn flush_area(frame: &mut Frame, pts: &[Point], base_y: f32, color: Color) {
    if pts.len() < 2 {
        return;
    }
    let path = Path::new(|b| {
        b.move_to(Point::new(pts[0].x, base_y));
        for p in pts {
            b.line_to(*p);
        }
        b.line_to(Point::new(pts[pts.len() - 1].x, base_y));
        b.close();
    });
    frame.fill(&path, color);
}

fn flush_segment(frame: &mut Frame, pts: &[Point], color: Color, width: f32) {
    if pts.len() >= 2 {
        let path = Path::new(|builder| {
            builder.move_to(pts[0]);
            for p in &pts[1..] {
                builder.line_to(*p);
            }
        });
        frame.stroke(
            &path,
            Stroke::default()
                .with_color(color)
                .with_width(width)
                .with_line_join(canvas::LineJoin::Round)
                .with_line_cap(canvas::LineCap::Round),
        );
    } else if pts.len() == 1 {
        frame.fill(&Path::circle(pts[0], 2.5), color);
    }
}
