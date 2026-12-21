use crate::app::{App, Tab};
use crate::graph::{self, Mirror};
use crate::ipc::Status;
use crate::state::{delta, format_delta, Point, GRAPH_POINTS};
use netd::ipc::{DaemonSnapshot, ProbeSnapshot, TestState};
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, Paragraph, Row, Table, Wrap};
use ratatui::Frame;
use std::time::{Duration, Instant};

const GREEN: Color = Color::Green;
const YELLOW: Color = Color::Yellow;
const RED: Color = Color::Red;
const NEUTRAL: Color = Color::Gray;
const DIM: Color = Color::DarkGray;
const ACCENT: Color = Color::Magenta;
const RX: Color = Color::Cyan;
const TX: Color = Color::Green;
const H3: Color = Color::LightMagenta;
const TAB_ACTIVE: Color = Color::White;
const FOOTER_BG: Color = Color::Indexed(236);

pub fn draw(frame: &mut Frame, app: &App) {
    let area = frame.area();
    let [header, body, footer] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(0),
        Constraint::Length(1),
    ])
    .areas(area);

    draw_header(frame, header, app);

    let now = Instant::now();
    match app.tab {
        Tab::Overview => draw_overview_tab(frame, body, app, now),
        Tab::Activity => draw_activity_tab(frame, body, app),
        Tab::Graph => draw_graph_tab(frame, body, app),
        Tab::Health => draw_health_tab(frame, body, app, now),
    }

    draw_footer(frame, footer, app);

    if app.help {
        draw_help(frame, area);
    }
}

fn draw_header(frame: &mut Frame, area: Rect, app: &App) {
    let (status, color) = header_status(app, area.width < 100);
    let status_width = (status.chars().count() as u16 + 1).min(area.width);
    let [left, right] =
        Layout::horizontal([Constraint::Min(0), Constraint::Length(status_width)]).areas(area);

    let mut tabs = vec![
        Span::styled(
            "netprobe",
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        ),
        Span::raw("  "),
    ];
    for (index, tab) in Tab::ALL.iter().enumerate() {
        if index > 0 {
            tabs.push(Span::raw("  "));
        }
        let style = if *tab == app.tab {
            Style::default()
                .fg(TAB_ACTIVE)
                .add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
        } else {
            Style::default().fg(DIM)
        };
        tabs.push(Span::styled(
            format!("{} {}", index + 1, tab.title()),
            style,
        ));
    }
    frame.render_widget(Paragraph::new(Line::from(tabs)), left);
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(status, Style::default().fg(color))))
            .alignment(Alignment::Right),
        right,
    );
}

fn header_status(app: &App, compact: bool) -> (String, Color) {
    let snapshot = app.snapshot();
    let colo = snapshot.map(|s| s.colo.as_str()).unwrap_or("?");
    let asn = snapshot.map(|s| s.asn.as_str()).unwrap_or("?");
    let uptime = snapshot
        .map(|s| fmt_uptime(s.uptime_s))
        .unwrap_or_else(|| "--:--:--".to_string());
    let (state, color) = match &app.status {
        Status::Connected => ("netd up", GREEN),
        Status::Connecting => ("netd ...", YELLOW),
        Status::Disconnected(_) => ("netd down", RED),
    };

    let asn = if compact {
        String::new()
    } else {
        format!("   ASN {asn}")
    };
    let badges = if compact {
        String::new()
    } else {
        let mut badges = String::new();
        if let Some(snapshot) = snapshot {
            match snapshot.interface.medium.as_str() {
                "wifi" => badges.push_str("  wifi"),
                "ethernet" => badges.push_str("  eth"),
                _ => {}
            }
            if let Some(qdisc) = &snapshot.interface.qdisc {
                badges.push_str(&format!("  {qdisc}"));
            }
            if !snapshot.drift.is_empty() {
                badges.push_str(&format!("  drift:{}", snapshot.drift.len()));
            }
            if !snapshot.findings.is_empty() {
                badges.push_str(&format!("  !{}", snapshot.findings.len()));
            }
        }
        badges
    };

    (
        format!("● {state}   colo {colo}{asn}{badges}   up {uptime}"),
        color,
    )
}

fn draw_graph_tab(frame: &mut Frame, area: Rect, app: &App) {
    let [top, middle, bottom, alert] = Layout::vertical([
        Constraint::Min(10),
        Constraint::Length(5),
        Constraint::Length(8),
        Constraint::Length(1),
    ])
    .areas(area);
    let [primary, _gap, side] = Layout::horizontal([
        Constraint::Percentage(67),
        Constraint::Length(1),
        Constraint::Percentage(32),
    ])
    .areas(top);

    draw_primary_graph(frame, primary, app);

    let [lifecycle, states] =
        Layout::vertical([Constraint::Ratio(1, 2), Constraint::Ratio(1, 2)]).areas(side);
    draw_lifecycle(frame, lifecycle, app);
    draw_probe_states(frame, states, app);

    draw_middle_strip(frame, middle, app);
    draw_bottom(frame, bottom, app);
    draw_alert_line(frame, alert, app);
}

/// Flat panel header: an accent tick, a bold title, then a rule to the edge.
fn panel(frame: &mut Frame, area: Rect, title: &str, accent: Color) -> Rect {
    if area.height == 0 {
        return area;
    }
    let [head, body] = Layout::vertical([Constraint::Length(1), Constraint::Min(0)]).areas(area);
    frame.render_widget(
        Paragraph::new(panel_header(title, area.width, accent)),
        head,
    );
    body
}

fn panel_header(title: &str, width: u16, accent: Color) -> Line<'static> {
    let label = format!(" {title} ");
    let used = 1 + label.chars().count();
    let rule = "─".repeat((width as usize).saturating_sub(used));

    Line::from(vec![
        Span::styled("▍", Style::default().fg(accent)),
        Span::styled(
            label,
            Style::default().fg(TAB_ACTIVE).add_modifier(Modifier::BOLD),
        ),
        Span::styled(rule, Style::default().fg(DIM)),
    ])
}

struct SeriesView {
    upper: Vec<f64>,
    lower: Vec<f64>,
    lower_label: &'static str,
    upper_now: f64,
    upper_avg: f64,
    upper_peak: f64,
    lower_now: f64,
    lower_avg: f64,
    lower_peak: f64,
}

fn series_view(app: &App) -> SeriesView {
    let points: Vec<&Point> = app.history.tail(GRAPH_POINTS).collect();
    let upper: Vec<f64> = points
        .iter()
        .map(|point| point.snapshot.p50_us as f64 / 1000.0)
        .collect();

    let canary_present = app.show_canary
        && points
            .iter()
            .any(|point| point.snapshot.h3_rtt_ms.is_some());
    let loss_present = points.iter().any(|point| point.snapshot.loss_pct > 0.0);
    let lower_label = if canary_present {
        "QUIC Δ"
    } else if loss_present {
        "loss"
    } else {
        "jitter"
    };

    let lower_raw: Vec<f64> = points
        .iter()
        .map(|point| lower_value(point, lower_label))
        .collect();
    let lower_peak = lower_raw.iter().copied().fold(0.0_f64, f64::max);
    let upper_peak = upper.iter().copied().fold(0.0_f64, f64::max);
    let lower = graph::normalized(&lower_raw, upper_peak.max(1.0));

    SeriesView {
        upper_now: upper.last().copied().unwrap_or(0.0),
        upper_avg: recent_avg(&points, |point| point.snapshot.p50_us as f64 / 1000.0),
        upper_peak,
        lower_now: lower_raw.last().copied().unwrap_or(0.0),
        lower_avg: recent_avg(&points, |point| lower_value(point, lower_label)),
        lower_peak,
        lower_label,
        lower,
        upper,
    }
}

fn lower_value(point: &Point, label: &str) -> f64 {
    match label {
        "QUIC Δ" => point
            .snapshot
            .h3_rtt_ms
            .map(|h3| (h3 as f64 * 1000.0 - point.snapshot.p50_us as f64).abs() / 1000.0)
            .unwrap_or(0.0),
        "loss" => point.snapshot.loss_pct as f64,
        _ => point.snapshot.jitter_us as f64 / 1000.0,
    }
}

fn lower_color(label: &str) -> Color {
    match label {
        "loss" => RED,
        "QUIC Δ" => H3,
        _ => TX,
    }
}

fn recent_avg(points: &[&Point], value: impl Fn(&Point) -> f64) -> f64 {
    let Some(last) = points.last() else {
        return 0.0;
    };
    let cutoff = last.at.checked_sub(Duration::from_secs(2));
    let mut sum = 0.0;
    let mut count = 0usize;

    for point in points
        .iter()
        .filter(|point| cutoff.is_none_or(|cutoff| point.at >= cutoff))
    {
        sum += value(point);
        count += 1;
    }

    if count == 0 {
        0.0
    } else {
        sum / count as f64
    }
}

fn draw_primary_graph(frame: &mut Frame, area: Rect, app: &App) {
    let body = panel(frame, area, "Traffic Over Time · primary", RX);
    let [top_stats, chart_row, x_axis, bottom_stats] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(1),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .areas(body);
    let series = series_view(app);
    let rtt_color = aggregate_color(app.snapshot());
    let low_color = lower_color(series.lower_label);

    stat_row(
        frame,
        top_stats,
        vec![
            Span::styled("↓ RTT ", Style::default().fg(RX)),
            Span::styled("now ", Style::default().fg(DIM)),
            Span::styled(fmt_ms_f(series.upper_now), Style::default().fg(rtt_color)),
            Span::styled("  2s avg ", Style::default().fg(DIM)),
            Span::styled(fmt_ms_f(series.upper_avg), Style::default().fg(NEUTRAL)),
        ],
        vec![
            Span::styled("peak ", Style::default().fg(DIM)),
            Span::styled(fmt_ms_f(series.upper_peak), Style::default().fg(NEUTRAL)),
        ],
    );

    let [gutter, plot] =
        Layout::horizontal([Constraint::Length(7), Constraint::Min(0)]).areas(chart_row);
    let labels = axis_labels(
        chart_row.height,
        fmt_ms_f(series.upper_peak),
        "0".to_string(),
        format!("-{}", fmt_ms_f(series.upper_peak)),
    );
    frame.render_widget(Paragraph::new(labels), gutter);

    graph::mirrored_braille(
        frame,
        plot,
        &Mirror {
            upper: &series.upper,
            lower: &series.lower,
            upper_color: RX,
            lower_color: low_color,
        },
    );

    draw_x_axis(frame, x_axis, app);

    stat_row(
        frame,
        bottom_stats,
        vec![
            Span::styled("↑ ", Style::default().fg(low_color)),
            Span::styled(format!("{} ", series.lower_label), Style::default().fg(DIM)),
            Span::styled("now ", Style::default().fg(DIM)),
            Span::styled(
                fmt_lower(series.lower_now, series.lower_label),
                Style::default().fg(low_color),
            ),
            Span::styled("  2s avg ", Style::default().fg(DIM)),
            Span::styled(
                fmt_lower(series.lower_avg, series.lower_label),
                Style::default().fg(NEUTRAL),
            ),
        ],
        vec![
            Span::styled("peak ", Style::default().fg(DIM)),
            Span::styled(
                fmt_lower(series.lower_peak, series.lower_label),
                Style::default().fg(NEUTRAL),
            ),
        ],
    );
}

fn stat_row(frame: &mut Frame, area: Rect, left: Vec<Span<'static>>, right: Vec<Span<'static>>) {
    let right_width: usize = right
        .iter()
        .map(|span| span.content.chars().count())
        .sum::<usize>()
        + 1;
    let right_width = (right_width as u16).min(area.width);
    let [left_area, right_area] =
        Layout::horizontal([Constraint::Min(0), Constraint::Length(right_width)]).areas(area);

    frame.render_widget(Paragraph::new(Line::from(left)), left_area);
    let mut right_spans = vec![Span::raw(" ")];
    right_spans.extend(right);
    frame.render_widget(
        Paragraph::new(Line::from(right_spans)).alignment(Alignment::Right),
        right_area,
    );
}

fn axis_labels(height: u16, top: String, middle: String, bottom: String) -> Vec<Line<'static>> {
    let mut labels = Vec::with_capacity(height as usize);
    for row in 0..height {
        let text = if row == 0 {
            top.clone()
        } else if row == height / 2 {
            middle.clone()
        } else if row + 1 == height {
            bottom.clone()
        } else {
            String::new()
        };
        labels.push(Line::from(text).alignment(Alignment::Right));
    }
    labels
}

fn draw_x_axis(frame: &mut Frame, area: Rect, app: &App) {
    let points: Vec<&Point> = app.history.tail(GRAPH_POINTS).collect();
    let span = match (points.first(), points.last()) {
        (Some(first), Some(last)) => last.at.saturating_duration_since(first.at),
        _ => Duration::ZERO,
    };
    let [left, middle, right] = Layout::horizontal([Constraint::Ratio(1, 3); 3]).areas(area);

    let left_text = if span.is_zero() {
        "0s".to_string()
    } else {
        format!("-{}", fmt_span(span))
    };
    let middle_text = if span.is_zero() {
        String::new()
    } else {
        format!("-{}", fmt_span(span / 2))
    };

    frame.render_widget(
        Paragraph::new(Span::styled(left_text, Style::default().fg(DIM))),
        left,
    );
    frame.render_widget(
        Paragraph::new(Span::styled(middle_text, Style::default().fg(DIM)))
            .alignment(Alignment::Center),
        middle,
    );
    frame.render_widget(
        Paragraph::new(Span::styled("Now", Style::default().fg(DIM))).alignment(Alignment::Right),
        right,
    );
}

fn fmt_span(span: Duration) -> String {
    let secs = span.as_secs();
    if secs < 60 {
        format!("{secs}s")
    } else if secs % 60 == 0 {
        format!("{}m", secs / 60)
    } else {
        format!("{}m{}s", secs / 60, secs % 60)
    }
}

fn draw_lifecycle(frame: &mut Frame, area: Rect, app: &App) {
    let body = panel(frame, area, "Probe Lifecycle", H3);
    let [stats, chart] = Layout::vertical([Constraint::Length(2), Constraint::Min(1)]).areas(body);
    let loss: Vec<f64> = app
        .history
        .tail(GRAPH_POINTS)
        .map(|point| point.snapshot.loss_pct as f64)
        .collect();
    let latest_loss = loss.last().copied().unwrap_or(0.0);
    let attempts: u64 = app
        .snapshot()
        .map(|snapshot| snapshot.probes.iter().map(|probe| probe.attempts).sum())
        .unwrap_or(0);
    let active = app
        .snapshot()
        .map(|snapshot| {
            snapshot
                .probes
                .iter()
                .filter(|probe| probe.attempts > 0)
                .count()
        })
        .unwrap_or(0);

    frame.render_widget(
        Paragraph::new(vec![
            Line::from(vec![
                Span::styled("ACTIVE ", Style::default().fg(DIM)),
                Span::styled(format!("{active}"), Style::default().fg(H3)),
                Span::styled("  ATTEMPTS ", Style::default().fg(DIM)),
                Span::styled(format!("{attempts}"), Style::default().fg(NEUTRAL)),
            ]),
            Line::from(vec![
                Span::styled("OK ", Style::default().fg(DIM)),
                Span::styled(
                    format!("{:.1}%", 100.0 - latest_loss),
                    Style::default().fg(GREEN),
                ),
                Span::styled("  TIMEOUT ", Style::default().fg(DIM)),
                Span::styled(
                    format!("{latest_loss:.1}%"),
                    Style::default().fg(if latest_loss > 0.0 { RED } else { GREEN }),
                ),
            ]),
        ]),
        stats,
    );

    graph::braille(frame, chart, &loss, H3);
}

fn draw_probe_states(frame: &mut Frame, area: Rect, app: &App) {
    let body = panel(frame, area, "Probe States", NEUTRAL);
    let probes: &[ProbeSnapshot] = app
        .snapshot()
        .map(|snapshot| snapshot.probes.as_slice())
        .unwrap_or(&[]);
    let max = probes
        .iter()
        .map(|probe| probe.p95_us)
        .max()
        .unwrap_or(1)
        .max(1) as f64;
    let bar_width = (body.width as usize).saturating_sub(8 + 9).min(20);

    let mut lines = Vec::new();
    for probe in probes.iter().take(body.height as usize) {
        let color = probe_color(probe);
        let value = if probe.attempts == 0 {
            "-".to_string()
        } else {
            fmt_ms(probe.p95_us)
        };
        lines.push(Line::from(vec![
            Span::styled(
                format!("{:<8}", short_kind(&probe.kind)),
                Style::default().fg(NEUTRAL),
            ),
            Span::styled(
                graph::ratio_bar(probe.p95_us as f64, max, bar_width),
                Style::default().fg(color),
            ),
            Span::styled(format!(" {value:>8}"), Style::default().fg(color)),
        ]));
    }
    if lines.is_empty() {
        lines.push(Line::from(Span::styled(
            "waiting for netd",
            Style::default().fg(DIM),
        )));
    }

    frame.render_widget(Paragraph::new(lines), body);
}

fn short_kind(kind: &str) -> &str {
    match kind {
        "primary" => "PRIMARY",
        "gateway" => "GATEWAY",
        "dns" => "DNS",
        other => other,
    }
}

fn draw_middle_strip(frame: &mut Frame, area: Rect, app: &App) {
    let [health, _gap_a, canary, _gap_b, edge] = Layout::horizontal([
        Constraint::Ratio(1, 3),
        Constraint::Length(1),
        Constraint::Ratio(1, 3),
        Constraint::Length(1),
        Constraint::Ratio(1, 3),
    ])
    .areas(area);
    let snapshot = app.snapshot().cloned().unwrap_or_default();

    let p95_color = if is_spike(&snapshot) { YELLOW } else { GREEN };
    let loss_color = if snapshot.loss_pct > 0.0 { RED } else { GREEN };
    section(
        frame,
        health,
        "Observed Network Health",
        NEUTRAL,
        vec![
            (
                "p50".to_string(),
                fmt_ms(snapshot.p50_us),
                aggregate_color(app.snapshot()),
            ),
            ("p95".to_string(), fmt_ms(snapshot.p95_us), p95_color),
            ("loss".to_string(), fmt_pct(snapshot.loss_pct), loss_color),
            ("jitter".to_string(), fmt_ms(snapshot.jitter_us), NEUTRAL),
        ],
    );

    let h3 = snapshot.h3_rtt_ms;
    let delta_color = h3
        .map(|ms| {
            if ms as f32 * 1000.0 > snapshot.p50_us as f32 {
                RED
            } else {
                GREEN
            }
        })
        .unwrap_or(NEUTRAL);
    section(
        frame,
        canary,
        "QUIC / UDP Canary",
        if snapshot.canary_enabled { H3 } else { DIM },
        vec![
            (
                "colo".to_string(),
                snapshot.colo.clone(),
                if snapshot.colo == "?" { NEUTRAL } else { H3 },
            ),
            ("ASN".to_string(), snapshot.asn.clone(), NEUTRAL),
            (
                "h3 RTT".to_string(),
                h3.map(|ms| format!("{ms}ms"))
                    .unwrap_or_else(|| "-".to_string()),
                if h3.is_some() { GREEN } else { NEUTRAL },
            ),
            (
                "Δ p50".to_string(),
                h3.map(|ms| format_delta(ms as f32 - snapshot.p50_us as f32 / 1000.0, 1, "ms"))
                    .unwrap_or_else(|| "-".to_string()),
                delta_color,
            ),
        ],
    );

    section(
        frame,
        edge,
        "CF Edge",
        RX,
        vec![
            (
                "colo".to_string(),
                snapshot.colo.clone(),
                if snapshot.colo == "?" { NEUTRAL } else { RX },
            ),
            ("ASN".to_string(), snapshot.asn.clone(), NEUTRAL),
            (
                "edge RTT".to_string(),
                h3.map(|ms| format!("{ms}ms"))
                    .unwrap_or_else(|| "-".to_string()),
                if h3.is_some() { GREEN } else { NEUTRAL },
            ),
            (
                "status".to_string(),
                if h3.is_some() { "reachable" } else { "unknown" }.to_string(),
                if h3.is_some() { GREEN } else { NEUTRAL },
            ),
        ],
    );
}

fn section(
    frame: &mut Frame,
    area: Rect,
    title: &str,
    accent: Color,
    rows: Vec<(String, String, Color)>,
) {
    let body = panel(frame, area, title, accent);
    let width = body.width as usize;
    let value_width = rows
        .iter()
        .map(|(_, value, _)| value.chars().count())
        .max()
        .unwrap_or(0);

    let lines: Vec<Line> = rows
        .into_iter()
        .take(body.height as usize)
        .map(|(label, value, color)| {
            leader(
                &label,
                &format!("{:>width$}", value, width = value_width),
                width,
                color,
            )
        })
        .collect();

    frame.render_widget(Paragraph::new(lines), body);
}

fn leader(label: &str, value: &str, width: usize, color: Color) -> Line<'static> {
    let label = format!("{label} ");
    let used = label.chars().count() + value.chars().count();
    let dots = width.saturating_sub(used + 1);

    Line::from(vec![
        Span::styled(label, Style::default().fg(NEUTRAL)),
        Span::styled(".".repeat(dots), Style::default().fg(DIM)),
        Span::styled(format!(" {value}"), Style::default().fg(color)),
    ])
}

fn draw_bottom(frame: &mut Frame, area: Rect, app: &App) {
    let [left, _gap, right] = Layout::horizontal([
        Constraint::Percentage(38),
        Constraint::Length(1),
        Constraint::Percentage(62),
    ])
    .areas(area);

    draw_ratio_bars(frame, left, app);
    draw_probe_table(frame, right, app);
}

fn draw_alert_line(frame: &mut Frame, area: Rect, app: &App) {
    let snapshot = app.snapshot();
    let line = if let Some(ab) = snapshot
        .and_then(|snapshot| snapshot.ab.as_ref())
        .filter(|ab| ab.state == TestState::Running)
    {
        let delta = ab
            .delta
            .map(|delta| format_delta(delta.p95_us / 1000.0, 1, "ms"))
            .unwrap_or_else(|| "-".to_string());
        Line::from(vec![
            Span::styled("A/B ", Style::default().fg(ACCENT)),
            Span::styled(
                format!("{} {}/{}s ", ab.label, ab.elapsed_s, ab.duration_s),
                Style::default().fg(NEUTRAL),
            ),
            Span::styled(
                format!("p95 Δ {delta}"),
                Style::default().fg(if ab.delta.is_some_and(|delta| delta.regressed) {
                    RED
                } else {
                    GREEN
                }),
            ),
        ])
    } else if let Some(snapshot) = snapshot.filter(|snapshot| !snapshot.findings.is_empty()) {
        let mut spans = vec![Span::styled("FINDINGS ", Style::default().fg(DIM))];
        for finding in snapshot.findings.iter().take(4) {
            let color = match finding.severity.as_str() {
                "critical" => RED,
                "warning" => YELLOW,
                _ => NEUTRAL,
            };
            spans.push(Span::styled(
                format!("{} ", finding.code.as_str()),
                Style::default().fg(color),
            ));
        }
        Line::from(spans)
    } else {
        Line::from(Span::styled("no findings", Style::default().fg(DIM)))
    };

    frame.render_widget(Paragraph::new(line), area);
}

fn draw_ratio_bars(frame: &mut Frame, area: Rect, app: &App) {
    let body = panel(frame, area, "Path RTT", TX);
    let snapshot = app.snapshot();
    let gateway = probe_by_kind(snapshot, "gateway").and_then(|probe| probe.last_us);
    let isp = probe_by_kind(snapshot, "dns")
        .and_then(|probe| probe.last_us)
        .or_else(|| probe_by_kind(snapshot, "primary").and_then(|probe| probe.last_us));
    let edge = snapshot
        .and_then(|snapshot| snapshot.h3_rtt_ms)
        .map(|ms| ms * 1000);

    let values = [
        ("Gateway", gateway, TX),
        ("ISP", isp, RX),
        ("CF Edge", edge, H3),
    ];
    let max = values
        .iter()
        .filter_map(|(_, value, _)| *value)
        .max()
        .unwrap_or(1)
        .max(1) as f64;
    let total: u64 = values
        .iter()
        .filter_map(|(_, value, _)| *value)
        .map(u64::from)
        .sum();

    let mut lines = Vec::new();
    for (label, value, color) in values {
        let text = value.map(fmt_ms).unwrap_or_else(|| "-".to_string());
        let pct = match value {
            Some(value) if total > 0 => {
                format!("{:>3.0}%", value as f64 / total as f64 * 100.0)
            }
            _ => "   -".to_string(),
        };
        let bar_width = (body.width as usize)
            .saturating_sub(8 + 2 + text.chars().count() + 1 + 4)
            .min(24);
        lines.push(Line::from(vec![
            Span::styled(format!("{label:<8}"), Style::default().fg(NEUTRAL)),
            Span::styled(
                graph::ratio_bar(value.unwrap_or(0) as f64, max, bar_width),
                Style::default().fg(if value.is_some() { color } else { DIM }),
            ),
            Span::styled(format!(" {text:>7}"), Style::default().fg(NEUTRAL)),
            Span::styled(format!(" {pct}"), Style::default().fg(DIM)),
        ]));
    }

    if let Some(best) = snapshot.and_then(|snapshot| snapshot.resolvers.first()) {
        lines.push(Line::from(vec![
            Span::styled("DNS ", Style::default().fg(DIM)),
            Span::styled(
                format!("{} {}", best.label, best.protocol),
                Style::default().fg(NEUTRAL),
            ),
            Span::styled(
                format!(
                    "  p95 {}  consistency {:.0}%",
                    fmt_ms(best.p95_us),
                    best.consistency_pct
                ),
                Style::default().fg(DIM),
            ),
        ]));
    }

    frame.render_widget(Paragraph::new(lines), body);
}

fn draw_probe_table(frame: &mut Frame, area: Rect, app: &App) {
    let body = panel(frame, area, "Targets · best first", RX);
    let snapshot = app.snapshot();
    let header = Row::new(["Target", "Proto", "Last", "p95", "Loss", "Δ5m"])
        .style(Style::default().fg(DIM).add_modifier(Modifier::BOLD));

    let rows: Vec<Row> = match snapshot {
        Some(snapshot) if !snapshot.targets.is_empty() => snapshot
            .targets
            .iter()
            .map(|target| {
                let proto = match target.id.kind.as_str() {
                    "dns" => "DNS",
                    "canary" => "QUIC",
                    _ => "TCP",
                };
                let color = if target.stats.loss_pct > 0.0 {
                    RED
                } else if (target.stats.p50_us > 0
                    && target.stats.p95_us as u64 > 2 * target.stats.p50_us as u64)
                    || target.delta.is_some_and(|delta| delta.regressed)
                {
                    YELLOW
                } else if target.stats.samples > 0 {
                    GREEN
                } else {
                    NEUTRAL
                };
                let delta_text = target
                    .delta
                    .map(|delta| format_delta(delta.p95_us / 1000.0, 1, "ms"))
                    .unwrap_or_else(|| "-".to_string());

                Row::new(vec![
                    target.id.to_string(),
                    proto.to_string(),
                    target
                        .stats
                        .last_seen_us
                        .map(fmt_ms)
                        .unwrap_or_else(|| "-".to_string()),
                    if target.stats.samples == 0 {
                        "-".to_string()
                    } else {
                        fmt_ms(target.stats.p95_us)
                    },
                    if target.stats.samples == 0 {
                        "-".to_string()
                    } else {
                        fmt_pct(target.stats.loss_pct)
                    },
                    delta_text,
                ])
                .style(Style::default().fg(color))
            })
            .collect(),
        Some(snapshot) => snapshot
            .probes
            .iter()
            .map(|probe| {
                let (p95, loss) = if probe.attempts == 0 {
                    ("-".to_string(), "-".to_string())
                } else {
                    (fmt_ms(probe.p95_us), fmt_pct(probe.loss_pct))
                };

                Row::new(vec![
                    probe.target.clone(),
                    probe.proto.clone(),
                    probe.last_us.map(fmt_ms).unwrap_or_else(|| "-".to_string()),
                    p95,
                    loss,
                    "-".to_string(),
                ])
                .style(Style::default().fg(probe_color(probe)))
            })
            .collect(),
        None => Vec::new(),
    };

    let widths = [
        Constraint::Min(14),
        Constraint::Length(5),
        Constraint::Length(8),
        Constraint::Length(8),
        Constraint::Length(6),
        Constraint::Length(8),
    ];
    frame.render_widget(
        Table::new(rows, widths).header(header).column_spacing(1),
        body,
    );
}

fn draw_overview_tab(frame: &mut Frame, area: Rect, app: &App, now: Instant) {
    let [summary_area, table_area] =
        Layout::vertical([Constraint::Length(8), Constraint::Min(0)]).areas(area);
    let snapshot = app.snapshot().cloned().unwrap_or_default();
    let baseline = app.history.baseline(now);
    let body = panel(frame, summary_area, "Network Summary", RX);

    let lines = vec![
        metric_line("RTT p50", snapshot.p50_us, baseline.p50_us),
        metric_line("RTT p95", snapshot.p95_us, baseline.p95_us),
        metric_line("jitter", snapshot.jitter_us, baseline.jitter_us),
        Line::from(vec![
            Span::styled("loss      ", Style::default().fg(NEUTRAL)),
            Span::styled(
                fmt_pct(snapshot.loss_pct),
                Style::default().fg(if snapshot.loss_pct > 0.0 { RED } else { GREEN }),
            ),
        ]),
        Line::from(vec![
            Span::styled("canary    ", Style::default().fg(NEUTRAL)),
            Span::styled(
                format!(
                    "{}  colo {}  ASN {}  h3 {}",
                    if snapshot.canary_enabled { "on" } else { "off" },
                    snapshot.colo,
                    snapshot.asn,
                    snapshot
                        .h3_rtt_ms
                        .map(|ms| format!("{ms}ms"))
                        .unwrap_or_else(|| "-".to_string())
                ),
                Style::default().fg(NEUTRAL),
            ),
        ]),
        Line::from(vec![
            Span::styled("daemon    ", Style::default().fg(NEUTRAL)),
            Span::styled(
                status_text(&app.status),
                Style::default().fg(status_color(&app.status)),
            ),
            Span::styled(
                format!("   uptime {}", fmt_uptime(snapshot.uptime_s)),
                Style::default().fg(DIM),
            ),
        ]),
        Line::from(vec![
            Span::styled("path      ", Style::default().fg(NEUTRAL)),
            Span::styled(
                format!(
                    "{}  qdisc {}  drift {}",
                    snapshot.interface.medium.as_str(),
                    snapshot.interface.qdisc.as_deref().unwrap_or("-"),
                    snapshot.drift.len()
                ),
                Style::default().fg(DIM),
            ),
        ]),
    ];
    frame.render_widget(Paragraph::new(lines), body);
    draw_probe_table(frame, table_area, app);
}

fn draw_activity_tab(frame: &mut Frame, area: Rect, app: &App) {
    let [chart_area, table_area] =
        Layout::vertical([Constraint::Min(8), Constraint::Length(10)]).areas(area);
    let body = panel(frame, chart_area, "RTT History", RX);
    let rtt: Vec<f64> = app
        .history
        .tail(GRAPH_POINTS)
        .map(|point| point.snapshot.p50_us as f64 / 1000.0)
        .collect();

    graph::braille(frame, body, &rtt, aggregate_color(app.snapshot()));
    draw_probe_table(frame, table_area, app);
}

fn draw_health_tab(frame: &mut Frame, area: Rect, app: &App, now: Instant) {
    let [metrics_area, chart_area] =
        Layout::vertical([Constraint::Length(9), Constraint::Min(0)]).areas(area);
    let snapshot = app.snapshot().cloned().unwrap_or_default();
    let baseline = app.history.baseline(now);
    let loss: Vec<f64> = app
        .history
        .tail(GRAPH_POINTS)
        .map(|point| point.snapshot.loss_pct as f64)
        .collect();
    let metrics = panel(frame, metrics_area, "5-Min Baseline Deltas", YELLOW);
    let chart = panel(
        frame,
        chart_area,
        "Loss History",
        if snapshot.loss_pct > 0.0 { RED } else { GREEN },
    );

    let lines = vec![
        metric_line("RTT p50", snapshot.p50_us, baseline.p50_us),
        metric_line("RTT p95", snapshot.p95_us, baseline.p95_us),
        metric_line("jitter", snapshot.jitter_us, baseline.jitter_us),
        Line::from(vec![
            Span::styled("loss      ", Style::default().fg(NEUTRAL)),
            Span::styled(
                format!(
                    "{}  baseline {}  {}",
                    fmt_pct(snapshot.loss_pct),
                    fmt_pct(baseline.loss_pct),
                    format_delta(delta(snapshot.loss_pct, baseline.loss_pct), 1, "pp")
                ),
                Style::default().fg(if snapshot.loss_pct > 0.0 { RED } else { GREEN }),
            ),
        ]),
        Line::from(vec![
            Span::styled("daemon    ", Style::default().fg(NEUTRAL)),
            Span::styled(
                status_text(&app.status),
                Style::default().fg(status_color(&app.status)),
            ),
            Span::styled(
                format!(
                    "   samples {}   canary {}",
                    app.history.len(),
                    if snapshot.canary_enabled { "on" } else { "off" }
                ),
                Style::default().fg(DIM),
            ),
        ]),
        Line::from(vec![
            Span::styled("export    ", Style::default().fg(NEUTRAL)),
            Span::styled(
                app.exported
                    .clone()
                    .unwrap_or_else(|| "press e".to_string()),
                Style::default().fg(DIM),
            ),
        ]),
        Line::from(vec![
            Span::styled("findings  ", Style::default().fg(NEUTRAL)),
            Span::styled(
                format!("{}", snapshot.findings.len()),
                Style::default().fg(if snapshot.findings.is_empty() {
                    GREEN
                } else {
                    YELLOW
                }),
            ),
            Span::styled(
                snapshot
                    .findings
                    .first()
                    .map(|finding| format!("  first {}", finding.code.as_str()))
                    .unwrap_or_default(),
                Style::default().fg(DIM),
            ),
        ]),
        Line::from(vec![
            Span::styled("test      ", Style::default().fg(NEUTRAL)),
            Span::styled(
                snapshot
                    .ab
                    .as_ref()
                    .map(|ab| {
                        format!(
                            "{:?} {} {}/{}s",
                            ab.state, ab.label, ab.elapsed_s, ab.duration_s
                        )
                    })
                    .unwrap_or_else(|| "idle".to_string()),
                Style::default().fg(DIM),
            ),
        ]),
    ];
    frame.render_widget(Paragraph::new(lines), metrics);
    graph::braille(
        frame,
        chart,
        &loss,
        if snapshot.loss_pct > 0.0 { RED } else { GREEN },
    );
}

fn metric_line(label: &str, current_us: u32, baseline_us: f32) -> Line<'static> {
    let current = current_us as f32 / 1000.0;
    let baseline = baseline_us / 1000.0;
    let change = delta(current, baseline);

    Line::from(vec![
        Span::styled(format!("{label:<10}"), Style::default().fg(NEUTRAL)),
        Span::styled(
            format!("{current:>7.1}ms  "),
            Style::default().fg(if change > 0.5 {
                RED
            } else if change < -0.5 {
                GREEN
            } else {
                NEUTRAL
            }),
        ),
        Span::styled(
            format!("base {baseline:.1}ms  {}", format_delta(change, 1, "ms")),
            Style::default().fg(DIM),
        ),
    ])
}

fn draw_footer(frame: &mut Frame, area: Rect, app: &App) {
    let [left, right] =
        Layout::horizontal([Constraint::Min(0), Constraint::Length(14)]).areas(area);

    let mut spans = vec![
        Span::styled("1-4", Style::default().fg(NEUTRAL)),
        Span::styled(" tabs  ", Style::default().fg(DIM)),
        Span::styled("r", Style::default().fg(NEUTRAL)),
        Span::styled(" probe  ", Style::default().fg(DIM)),
        Span::styled("c", Style::default().fg(NEUTRAL)),
        Span::styled(" canary  ", Style::default().fg(DIM)),
        Span::styled("t", Style::default().fg(NEUTRAL)),
        Span::styled(" test  ", Style::default().fg(DIM)),
        Span::styled("d", Style::default().fg(NEUTRAL)),
        Span::styled(" diag  ", Style::default().fg(DIM)),
        Span::styled("e", Style::default().fg(NEUTRAL)),
        Span::styled(" export", Style::default().fg(DIM)),
    ];
    if let Some(status) = &app.exported {
        spans.push(Span::styled("  │  ", Style::default().fg(DIM)));
        spans.push(Span::styled(status.clone(), Style::default().fg(GREEN)));
    }

    frame.render_widget(
        Paragraph::new(Line::from(spans)).style(Style::default().bg(FOOTER_BG)),
        left,
    );
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("h", Style::default().fg(NEUTRAL)),
            Span::styled(" help  ", Style::default().fg(DIM)),
            Span::styled("q", Style::default().fg(NEUTRAL)),
            Span::styled(" quit", Style::default().fg(DIM)),
        ]))
        .alignment(Alignment::Right)
        .style(Style::default().bg(FOOTER_BG)),
        right,
    );
}

fn draw_help(frame: &mut Frame, area: Rect) {
    let popup = centered_rect(area, 64, 14);
    frame.render_widget(Clear, popup);

    let lines = vec![
        Line::from(Span::styled(
            "KEYS",
            Style::default().fg(TAB_ACTIVE).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        key_line(
            "1-4",
            "switch between Overview, Activity, Graph, and Health",
        ),
        key_line("r", "force a probe now"),
        key_line("c", "toggle the canary probe and its graph series"),
        key_line("t", "start or stop a 30-second A/B test"),
        key_line("d", "export a redacted diagnostic report"),
        key_line("e", "export the snapshot and 5-minute baseline as JSON"),
        key_line("h", "toggle this help"),
        key_line("q", "quit"),
    ];

    frame.render_widget(
        Paragraph::new(lines)
            .block(Block::bordered().title(" netprobe "))
            .wrap(Wrap { trim: true }),
        popup,
    );
}

fn key_line(key: &str, description: &str) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{key:<5}"), Style::default().fg(ACCENT)),
        Span::styled(description.to_string(), Style::default().fg(NEUTRAL)),
    ])
}

fn centered_rect(area: Rect, width: u16, height: u16) -> Rect {
    let width = width.min(area.width);
    let height = height.min(area.height);
    Rect {
        x: area.x + (area.width - width) / 2,
        y: area.y + (area.height - height) / 2,
        width,
        height,
    }
}

fn probe_by_kind<'a>(
    snapshot: Option<&'a DaemonSnapshot>,
    kind: &str,
) -> Option<&'a ProbeSnapshot> {
    snapshot?.probes.iter().find(|probe| probe.kind == kind)
}

fn aggregate_color(snapshot: Option<&DaemonSnapshot>) -> Color {
    match snapshot {
        None => NEUTRAL,
        Some(snapshot) if snapshot.loss_pct > 0.0 => RED,
        Some(snapshot) if is_spike(snapshot) => YELLOW,
        Some(snapshot) if snapshot.p50_us > 0 => GREEN,
        Some(_) => NEUTRAL,
    }
}

fn is_spike(snapshot: &DaemonSnapshot) -> bool {
    snapshot.p50_us > 0 && snapshot.p95_us as u64 > 2 * snapshot.p50_us as u64
}

fn probe_color(probe: &ProbeSnapshot) -> Color {
    if probe.attempts == 0 {
        NEUTRAL
    } else if probe.loss_pct > 0.0 {
        RED
    } else if probe.p50_us > 0 && probe.p95_us as u64 > 2 * probe.p50_us as u64 {
        YELLOW
    } else {
        GREEN
    }
}

fn status_text(status: &Status) -> String {
    match status {
        Status::Connecting => "connecting".to_string(),
        Status::Connected => "connected".to_string(),
        Status::Disconnected(reason) => format!("disconnected: {reason}"),
    }
}

fn status_color(status: &Status) -> Color {
    match status {
        Status::Connecting => YELLOW,
        Status::Connected => GREEN,
        Status::Disconnected(_) => RED,
    }
}

fn fmt_ms(us: u32) -> String {
    fmt_ms_f(us as f64 / 1000.0)
}

fn fmt_ms_f(ms: f64) -> String {
    format!("{ms:.1}ms")
}

fn fmt_lower(value: f64, label: &str) -> String {
    if label == "loss" {
        format!("{value:.1}%")
    } else {
        fmt_ms_f(value)
    }
}

fn fmt_pct(pct: f32) -> String {
    format!("{pct:.1}%")
}

fn fmt_uptime(seconds: u64) -> String {
    format!(
        "{:02}:{:02}:{:02}",
        seconds / 3600,
        (seconds % 3600) / 60,
        seconds % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uptime_formats_as_clock() {
        assert_eq!(fmt_uptime(0), "00:00:00");
        assert_eq!(fmt_uptime(75), "00:01:15");
        assert_eq!(fmt_uptime(3_725), "01:02:05");
    }

    #[test]
    fn duration_labels_switch_units() {
        assert_eq!(fmt_span(Duration::from_secs(0)), "0s");
        assert_eq!(fmt_span(Duration::from_secs(45)), "45s");
        assert_eq!(fmt_span(Duration::from_secs(90)), "1m30s");
        assert_eq!(fmt_span(Duration::from_secs(180)), "3m");
    }

    #[test]
    fn spike_needs_double_p95_over_p50() {
        let mut snapshot = DaemonSnapshot {
            p50_us: 10_000,
            p95_us: 19_999,
            ..Default::default()
        };
        assert!(!is_spike(&snapshot));

        snapshot.p95_us = 20_001;
        assert!(is_spike(&snapshot));

        snapshot.p50_us = 0;
        assert!(!is_spike(&snapshot));
    }

    #[test]
    fn aggregate_color_follows_loss_then_spike_then_health() {
        assert_eq!(aggregate_color(None), NEUTRAL);
        assert_eq!(
            aggregate_color(Some(&DaemonSnapshot {
                p50_us: 10_000,
                p95_us: 12_000,
                ..Default::default()
            })),
            GREEN
        );
        assert_eq!(
            aggregate_color(Some(&DaemonSnapshot {
                p50_us: 10_000,
                p95_us: 30_000,
                ..Default::default()
            })),
            YELLOW
        );
        assert_eq!(
            aggregate_color(Some(&DaemonSnapshot {
                p50_us: 10_000,
                p95_us: 30_000,
                loss_pct: 1.0,
                ..Default::default()
            })),
            RED
        );
    }

    #[test]
    fn leader_fills_the_remaining_width() {
        let line = leader("p50", "9.5ms", 20, GREEN);
        let text: String = line
            .spans
            .iter()
            .map(|span| span.content.as_ref())
            .collect();
        assert_eq!(text.chars().count(), 20);
        assert!(text.starts_with("p50 "));
        assert!(text.ends_with(" 9.5ms"));
    }

    #[test]
    fn panel_header_fills_the_width() {
        let header = panel_header("Observed", 30, NEUTRAL);
        let text: String = header
            .spans
            .iter()
            .map(|span| span.content.as_ref())
            .collect();
        assert_eq!(text.chars().count(), 30);
        assert!(text.starts_with('▍'));
        assert!(text.contains("Observed"));
    }

    #[test]
    fn axis_labels_place_top_middle_and_bottom() {
        let labels = axis_labels(
            5,
            "9.5ms".to_string(),
            "0".to_string(),
            "-9.5ms".to_string(),
        );
        let text: Vec<String> = labels
            .iter()
            .map(|line| {
                line.spans
                    .iter()
                    .map(|span| span.content.as_ref())
                    .collect()
            })
            .collect();
        assert_eq!(text[0], "9.5ms");
        assert_eq!(text[2], "0");
        assert_eq!(text[4], "-9.5ms");
    }

    fn test_app() -> App {
        let (tx, _rx) = tokio::sync::watch::channel(crate::ipc::CommandSlot::default());
        let mut app = App::new(tx);
        app.status = Status::Connected;
        let now = Instant::now();

        for seq in 0..4u64 {
            app.history.push(Point {
                at: now,
                snapshot: DaemonSnapshot {
                    p50_us: 10_000 + seq as u32 * 500,
                    p95_us: 12_000 + seq as u32 * 500,
                    jitter_us: 500,
                    colo: "ALG".to_string(),
                    asn: "13335".to_string(),
                    uptime_s: 12,
                    seq,
                    canary_enabled: true,
                    h3_rtt_ms: Some(14),
                    probes: vec![ProbeSnapshot {
                        kind: "primary".to_string(),
                        target: "1.1.1.1:443".to_string(),
                        proto: "TCP".to_string(),
                        attempts: seq + 1,
                        last_us: Some(10_000),
                        p50_us: 10_000,
                        p95_us: 12_000,
                        loss_pct: 0.0,
                    }],
                    ..Default::default()
                },
            });
        }

        app
    }

    #[test]
    fn graph_tab_renders_the_expected_panels() {
        use ratatui::backend::TestBackend;
        use ratatui::Terminal;

        let app = test_app();
        let mut terminal = Terminal::new(TestBackend::new(110, 30)).unwrap();
        terminal.draw(|frame| draw(frame, &app)).unwrap();

        let buffer = terminal.backend().buffer();
        let width = buffer.area.width as usize;
        let screen: String = buffer
            .content()
            .chunks(width)
            .map(|row| {
                row.iter()
                    .map(|cell| cell.symbol())
                    .collect::<String>()
                    .trim_end()
                    .to_string()
            })
            .collect::<Vec<_>>()
            .join("\n");
        println!("{screen}");

        for needle in [
            "Traffic Over Time",
            "Probe Lifecycle",
            "Probe States",
            "Observed Network Health",
            "QUIC / UDP Canary",
            "CF Edge",
            "Path RTT",
            "Targets · best first",
            "netd up",
        ] {
            assert!(screen.contains(needle), "missing {needle:?}");
        }
    }
}
