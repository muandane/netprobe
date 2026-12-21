use ratatui::layout::Rect;
use ratatui::style::Color;
use ratatui::symbols::Marker;
use ratatui::widgets::canvas::{Canvas, Context, Line as CanvasLine, Points};
use ratatui::Frame;

pub const BAR_FILLED: char = '█';
pub const BAR_EMPTY: char = '░';

/// Flat horizontal ratio bar, clamped to `0..=max`.
pub fn ratio_bar(value: f64, max: f64, width: usize) -> String {
    if width == 0 {
        return String::new();
    }

    let ratio = if max > 0.0 {
        (value.max(0.0) / max).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let filled = (ratio * width as f64).round() as usize;

    let mut bar = String::with_capacity(width * BAR_FILLED.len_utf8());
    bar.extend(std::iter::repeat_n(BAR_FILLED, filled));
    bar.extend(std::iter::repeat_n(BAR_EMPTY, width - filled));
    bar
}

/// Rescale a series so its peak equals `target_peak`. Empty, flat, or
/// non-positive target series map to zeros.
pub fn normalized(values: &[f64], target_peak: f64) -> Vec<f64> {
    let peak = values.iter().copied().fold(0.0_f64, f64::max);
    if peak <= 0.0 || target_peak <= 0.0 {
        return vec![0.0; values.len()];
    }
    values
        .iter()
        .map(|value| value / peak * target_peak)
        .collect()
}

pub struct Mirror<'a> {
    pub upper: &'a [f64],
    pub lower: &'a [f64],
    pub upper_color: Color,
    pub lower_color: Color,
}

/// Braille chart with the upper series above `y = 0` and the lower series
/// mirrored below it.
pub fn mirrored_braille(frame: &mut Frame, area: Rect, mirror: &Mirror<'_>) {
    let len = mirror.upper.len().max(mirror.lower.len());
    if len == 0 || area.width == 0 || area.height == 0 {
        return;
    }

    let x_max = (len.max(2) - 1) as f64;
    let peak = mirror
        .upper
        .iter()
        .chain(mirror.lower.iter())
        .fold(1.0_f64, |peak, value| peak.max(value.abs()));
    let upper: Vec<(f64, f64)> = mirror
        .upper
        .iter()
        .enumerate()
        .map(|(i, value)| (i as f64, *value))
        .collect();
    let lower: Vec<(f64, f64)> = mirror
        .lower
        .iter()
        .enumerate()
        .map(|(i, value)| (i as f64, -*value))
        .collect();

    let canvas = Canvas::default()
        .marker(Marker::Braille)
        .x_bounds([0.0, x_max])
        .y_bounds([-peak, peak])
        .paint(|ctx| {
            ctx.draw(&CanvasLine {
                x1: 0.0,
                y1: 0.0,
                x2: x_max,
                y2: 0.0,
                color: Color::DarkGray,
            });
            draw_series(ctx, &lower, mirror.lower_color);
            draw_series(ctx, &upper, mirror.upper_color);
        });

    frame.render_widget(canvas, area);
}

/// Single-series Braille chart anchored at zero.
pub fn braille(frame: &mut Frame, area: Rect, values: &[f64], color: Color) {
    if values.is_empty() || area.width == 0 || area.height == 0 {
        return;
    }

    let x_max = (values.len().max(2) - 1) as f64;
    let peak = values.iter().copied().fold(0.0_f64, f64::max).max(1.0);
    let points: Vec<(f64, f64)> = values
        .iter()
        .enumerate()
        .map(|(i, value)| (i as f64, value.max(0.0)))
        .collect();

    let canvas = Canvas::default()
        .marker(Marker::Braille)
        .x_bounds([0.0, x_max])
        .y_bounds([0.0, peak])
        .paint(|ctx| draw_series(ctx, &points, color));

    frame.render_widget(canvas, area);
}

fn draw_series(ctx: &mut Context, points: &[(f64, f64)], color: Color) {
    if points.is_empty() {
        return;
    }

    // Vertical stems fill the area below each sample, which gives Braille the
    // dense dotted look of a terminal area chart.
    for (x, y) in points {
        if *y != 0.0 {
            ctx.draw(&CanvasLine {
                x1: *x,
                y1: 0.0,
                x2: *x,
                y2: *y,
                color,
            });
        }
    }

    if points.len() < 2 {
        ctx.draw(&Points {
            coords: points,
            color,
        });
        return;
    }

    for pair in points.windows(2) {
        ctx.draw(&CanvasLine {
            x1: pair[0].0,
            y1: pair[0].1,
            x2: pair[1].0,
            y2: pair[1].1,
            color,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ratio_bar_fills_proportionally_and_clamps() {
        assert_eq!(ratio_bar(0.0, 100.0, 4), "░░░░");
        assert_eq!(ratio_bar(50.0, 100.0, 4), "██░░");
        assert_eq!(ratio_bar(100.0, 100.0, 4), "████");
        assert_eq!(ratio_bar(200.0, 100.0, 4), "████");
        assert_eq!(ratio_bar(-5.0, 100.0, 4), "░░░░");
        assert_eq!(ratio_bar(1.0, 0.0, 4), "░░░░");
        assert_eq!(ratio_bar(1.0, 10.0, 0), "");
    }

    #[test]
    fn normalized_scales_to_the_target_peak() {
        assert_eq!(normalized(&[0.0, 1.0, 2.0], 10.0), vec![0.0, 5.0, 10.0]);
        assert_eq!(normalized(&[0.0, 0.0], 10.0), vec![0.0, 0.0]);
        assert_eq!(normalized(&[], 10.0), Vec::<f64>::new());
        assert_eq!(normalized(&[1.0, 2.0], 0.0), vec![0.0, 0.0]);
    }
}
