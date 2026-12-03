//! Visual language: graphite surfaces, restrained accents, terminal palette.
//!
//! Colors are defined once here so the application chrome and the terminal
//! renderer cannot drift apart.

use iced::Color;

use crate::terminal::Color as TermColor;

/// Window background.
pub const BG: Color = Color {
    r: 0.043,
    g: 0.047,
    b: 0.055,
    a: 1.0,
};
/// Sidebar and panel surface.
pub const SURFACE: Color = Color {
    r: 0.067,
    g: 0.073,
    b: 0.086,
    a: 1.0,
};
/// Raised surface: dialogs, inputs, active tabs.
pub const SURFACE_RAISED: Color = Color {
    r: 0.094,
    g: 0.102,
    b: 0.118,
    a: 1.0,
};
/// Hairline border.
pub const BORDER: Color = Color {
    r: 0.16,
    g: 0.17,
    b: 0.196,
    a: 1.0,
};
/// Primary text.
pub const TEXT: Color = Color {
    r: 0.878,
    g: 0.886,
    b: 0.902,
    a: 1.0,
};
/// Secondary text and metadata.
pub const TEXT_DIM: Color = Color {
    r: 0.55,
    g: 0.57,
    b: 0.6,
    a: 1.0,
};
/// Accent for primary actions.
pub const ACCENT: Color = Color {
    r: 0.44,
    g: 0.66,
    b: 0.94,
    a: 1.0,
};
/// Destructive actions and errors.
pub const DANGER: Color = Color {
    r: 0.91,
    g: 0.42,
    b: 0.42,
    a: 1.0,
};
/// Healthy connection indicator.
pub const OK: Color = Color {
    r: 0.45,
    g: 0.78,
    b: 0.55,
    a: 1.0,
};
/// Pending or connecting indicator.
pub const WARN: Color = Color {
    r: 0.89,
    g: 0.72,
    b: 0.42,
    a: 1.0,
};

/// The 16 ANSI colors, tuned for a dark graphite surface.
const ANSI: [Color; 16] = [
    Color { r: 0.14, g: 0.15, b: 0.18, a: 1.0 },
    Color { r: 0.87, g: 0.42, b: 0.44, a: 1.0 },
    Color { r: 0.52, g: 0.78, b: 0.52, a: 1.0 },
    Color { r: 0.85, g: 0.72, b: 0.45, a: 1.0 },
    Color { r: 0.45, g: 0.62, b: 0.92, a: 1.0 },
    Color { r: 0.76, g: 0.55, b: 0.88, a: 1.0 },
    Color { r: 0.45, g: 0.78, b: 0.82, a: 1.0 },
    Color { r: 0.80, g: 0.81, b: 0.83, a: 1.0 },
    Color { r: 0.34, g: 0.36, b: 0.40, a: 1.0 },
    Color { r: 0.96, g: 0.55, b: 0.57, a: 1.0 },
    Color { r: 0.64, g: 0.88, b: 0.64, a: 1.0 },
    Color { r: 0.96, g: 0.84, b: 0.58, a: 1.0 },
    Color { r: 0.58, g: 0.74, b: 0.99, a: 1.0 },
    Color { r: 0.86, g: 0.66, b: 0.96, a: 1.0 },
    Color { r: 0.58, g: 0.90, b: 0.94, a: 1.0 },
    Color { r: 0.94, g: 0.95, b: 0.96, a: 1.0 },
];

/// Resolves a snapshot color against the terminal surface.
pub fn terminal(color: TermColor, fallback: Color) -> Color {
    match color {
        TermColor::Default => fallback,
        TermColor::Indexed(index) => indexed(index),
        TermColor::Rgb(r, g, b) => Color {
            r: r as f32 / 255.0,
            g: g as f32 / 255.0,
            b: b as f32 / 255.0,
            a: 1.0,
        },
    }
}

fn indexed(index: u8) -> Color {
    match index {
        0..=15 => ANSI[index as usize],
        16..=231 => {
            let i = index - 16;
            let steps = [0u8, 95, 135, 175, 215, 255];
            Color {
                r: steps[(i / 36) as usize] as f32 / 255.0,
                g: steps[((i % 36) / 6) as usize] as f32 / 255.0,
                b: steps[(i % 6) as usize] as f32 / 255.0,
                a: 1.0,
            }
        }
        _ => {
            let level = 8 + (index - 232) * 10;
            Color {
                r: level as f32 / 255.0,
                g: level as f32 / 255.0,
                b: level as f32 / 255.0,
                a: 1.0,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_colors_resolve_to_the_terminal_surface() {
        assert_eq!(terminal(TermColor::Default, TEXT), TEXT);
    }

    #[test]
    fn ansi_and_extended_palettes_resolve() {
        assert_eq!(terminal(TermColor::Indexed(1), TEXT), ANSI[1]);

        let cube = indexed(16);
        assert_eq!((cube.r, cube.g, cube.b), (0.0, 0.0, 0.0));

        let gray = indexed(232);
        assert!((gray.r - 8.0 / 255.0).abs() < f32::EPSILON);

        assert_eq!(indexed(255).r, 238.0 / 255.0);
    }

    #[test]
    fn truecolor_is_preserved() {
        let color = terminal(TermColor::Rgb(10, 20, 30), TEXT);
        assert!((color.r - 10.0 / 255.0).abs() < f32::EPSILON);
        assert!((color.b - 30.0 / 255.0).abs() < f32::EPSILON);
    }
}
