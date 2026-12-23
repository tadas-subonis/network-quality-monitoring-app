use iced::widget::{button, container};
use iced::{Border, Color, Font};

// Obsidian Telemetry Palette
pub const BG_VOID: Color = Color::from_rgb(0.031, 0.043, 0.063); // #080B10
pub const BG_SURFACE: Color = Color::from_rgb(0.055, 0.075, 0.106); // #0E131B
pub const BG_ELEVATED: Color = Color::from_rgb(0.075, 0.102, 0.141); // #131A24
pub const BG_HOVER: Color = Color::from_rgb(0.102, 0.137, 0.192); // #1A2331

pub const BORDER_HAIRLINE: Color = Color::from_rgb(0.118, 0.153, 0.212); // #1E2736
pub const BORDER_SUBTLE: Color = Color::from_rgba(1.0, 1.0, 1.0, 0.065);

pub const TEXT_ICE: Color = Color::from_rgb(0.929, 0.949, 0.969); // #EDF2F7
pub const TEXT_SOFT: Color = Color::from_rgb(0.710, 0.761, 0.831); // #B5C2D4
pub const TEXT_MIST: Color = Color::from_rgb(0.451, 0.514, 0.604); // #73839A

pub const EMERALD: Color = Color::from_rgb(0.173, 0.898, 0.608); // #2CE59B
pub const AMBER: Color = Color::from_rgb(0.965, 0.718, 0.235); // #F6B73C
pub const CORAL: Color = Color::from_rgb(1.000, 0.329, 0.408); // #FF5468
pub const CYAN: Color = Color::from_rgb(0.220, 0.741, 0.973); // #38BDF8
pub const VIOLET: Color = Color::from_rgb(0.655, 0.545, 0.980); // #A78BFA

pub const MONO: Font = Font::MONOSPACE;

pub fn surface_style(_: &iced::Theme) -> container::Style {
    container::Style {
        background: Some(BG_SURFACE.into()),
        border: Border {
            color: BORDER_HAIRLINE,
            width: 1.0,
            radius: 12.0.into(),
        },
        ..Default::default()
    }
}

pub fn tile_style(_: &iced::Theme) -> container::Style {
    container::Style {
        background: Some(BG_ELEVATED.into()),
        border: Border {
            color: BORDER_SUBTLE,
            width: 1.0,
            radius: 10.0.into(),
        },
        ..Default::default()
    }
}

pub fn pill_style(accent: Color) -> impl Fn(&iced::Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Color { a: 0.13, ..accent }.into()),
        border: Border {
            color: Color { a: 0.40, ..accent },
            width: 1.0,
            radius: 999.0.into(),
        },
        ..Default::default()
    }
}

pub fn rail_card_style(accent: Color) -> impl Fn(&iced::Theme) -> container::Style {
    move |_| container::Style {
        background: Some(BG_SURFACE.into()),
        border: Border {
            color: Color { a: 0.28, ..accent },
            width: 1.0,
            radius: 10.0.into(),
        },
        ..Default::default()
    }
}

pub fn ghost_btn_style(active: bool) -> impl Fn(&iced::Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = if active {
            Color::from_rgb(0.118, 0.173, 0.247)
        } else if matches!(status, button::Status::Hovered) {
            BG_HOVER
        } else {
            BG_ELEVATED
        };
        let border_col = if active {
            Color { a: 0.65, ..CYAN }
        } else if matches!(status, button::Status::Hovered) {
            Color::from_rgba(1.0, 1.0, 1.0, 0.16)
        } else {
            BORDER_HAIRLINE
        };
        button::Style {
            background: Some(bg.into()),
            text_color: if active { TEXT_ICE } else { TEXT_SOFT },
            border: Border {
                color: border_col,
                width: 1.0,
                radius: 8.0.into(),
            },
            ..Default::default()
        }
    }
}

pub fn accent_btn_style(_: &iced::Theme, status: button::Status) -> button::Style {
    let alpha = match status {
        button::Status::Hovered => 0.26,
        button::Status::Pressed => 0.34,
        button::Status::Disabled => 0.08,
        _ => 0.18,
    };
    button::Style {
        background: Some(Color { a: alpha, ..CYAN }.into()),
        text_color: if matches!(status, button::Status::Disabled) {
            TEXT_MIST
        } else {
            CYAN
        },
        border: Border {
            color: Color {
                a: if matches!(status, button::Status::Disabled) {
                    0.18
                } else {
                    0.55
                },
                ..CYAN
            },
            width: 1.0,
            radius: 8.0.into(),
        },
        ..Default::default()
    }
}

pub fn seg_tab_style(active: bool) -> impl Fn(&iced::Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = if active {
            BG_ELEVATED
        } else if matches!(status, button::Status::Hovered) {
            Color::from_rgba(1.0, 1.0, 1.0, 0.04)
        } else {
            Color::TRANSPARENT
        };
        button::Style {
            background: Some(bg.into()),
            text_color: if active { TEXT_ICE } else { TEXT_MIST },
            border: Border {
                color: if active {
                    Color::from_rgba(1.0, 1.0, 1.0, 0.12)
                } else {
                    Color::TRANSPARENT
                },
                width: 1.0,
                radius: 8.0.into(),
            },
            ..Default::default()
        }
    }
}
