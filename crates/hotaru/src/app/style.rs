//! The window's look, drawn from the design tokens in `hotaru-ui`.

use hotaru_scan::device::Kind;
use hotaru_ui::icon::Icon;
use hotaru_ui::widget::mix;
use hotaru_ui::{Palette, Scheme, radius, space};
use iced::widget::{button, container, svg, text, text_input};
use iced::{Background, Border, Color, Element, Shadow, Theme, Vector};

/// An iced theme built from `palette`, so stock widgets match the custom ones.
pub fn theme(palette: Palette) -> Theme {
    let name = match palette.scheme {
        Scheme::Dark => "Hotaru dark",
        Scheme::Light => "Hotaru light",
    };
    Theme::custom(
        name,
        iced::theme::Palette {
            background: palette.background,
            text: palette.text,
            primary: palette.accent,
            success: palette.success,
            warning: palette.warning,
            danger: palette.danger,
        },
    )
}

pub fn background(palette: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        text_color: Some(palette.text),
        background: Some(Background::Color(palette.background)),
        ..container::Style::default()
    }
}

/// A raised area: the sidebar, the detail panel, the header.
pub fn panel(palette: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        text_color: Some(palette.text),
        background: Some(Background::Color(palette.surface[0])),
        border: Border {
            color: palette.border,
            width: 1.0,
            radius: radius::CARD.into(),
        },
        ..container::Style::default()
    }
}

/// A dialog card floating over a dimmed window.
pub fn card(palette: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        text_color: Some(palette.text),
        background: Some(Background::Color(palette.surface[0])),
        border: Border {
            color: palette.border,
            width: 1.0,
            radius: radius::FLOATING.into(),
        },
        shadow: Shadow {
            color: Color::BLACK.scale_alpha(0.35),
            offset: Vector::new(0.0, 12.0),
            blur_radius: 32.0,
        },
        snap: true,
    }
}

pub fn scrim(palette: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        background: Some(Background::Color(palette.scrim)),
        ..container::Style::default()
    }
}

/// A banner across the top of the results, tinted with `tone`.
pub fn banner(palette: Palette, tone: Color) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        text_color: Some(palette.text),
        background: Some(Background::Color(mix(palette.surface[0], tone, 0.14))),
        border: Border {
            color: tone.scale_alpha(0.45),
            width: 1.0,
            radius: radius::CONTROL.into(),
        },
        ..container::Style::default()
    }
}

/// A block of commands to copy into a terminal.
pub fn code(palette: Palette) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        text_color: Some(palette.text),
        background: Some(Background::Color(palette.surface[0])),
        border: Border {
            color: palette.border,
            width: 1.0,
            radius: radius::CONTROL.into(),
        },
        ..container::Style::default()
    }
}

/// A row of the results table.
pub fn row(
    palette: Palette,
    selected: bool,
    striped: bool,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let background = match (selected, status) {
            (true, _) => Some(mix(palette.surface[1], palette.accent, 0.10)),
            (false, button::Status::Hovered | button::Status::Pressed) => Some(palette.surface[1]),
            (false, _) if striped => Some(palette.surface[0].scale_alpha(0.55)),
            _ => None,
        };
        button::Style {
            background: background.map(Background::Color),
            text_color: palette.text,
            border: Border {
                radius: radius::CONTROL.into(),
                ..Border::default()
            },
            shadow: Shadow::default(),
            snap: true,
        }
    }
}

pub fn input(
    palette: Palette,
    error: bool,
) -> impl Fn(&Theme, text_input::Status) -> text_input::Style {
    move |_, status| {
        let border = match (error, status) {
            (true, _) => palette.danger,
            (false, text_input::Status::Focused { .. }) => palette.accent,
            (false, text_input::Status::Hovered) => palette.muted.scale_alpha(0.6),
            _ => palette.border,
        };
        text_input::Style {
            background: Background::Color(palette.surface[0]),
            border: Border {
                color: border,
                width: 1.0,
                radius: radius::CONTROL.into(),
            },
            icon: palette.muted,
            placeholder: palette.muted,
            value: palette.text,
            selection: palette.accent.scale_alpha(0.35),
        }
    }
}

/// A small rounded label such as "New".
pub fn badge<'a, Message: 'a>(
    label: impl text::IntoFragment<'a>,
    tone: Color,
) -> Element<'a, Message> {
    container(
        text(label)
            .size(11)
            .color(tone)
            .wrapping(text::Wrapping::None),
    )
    .padding([1.0, space::S - 2.0])
    .style(move |_| container::Style {
        background: Some(Background::Color(tone.scale_alpha(0.16))),
        border: Border {
            radius: radius::PILL.into(),
            ..Border::default()
        },
        ..container::Style::default()
    })
    .into()
}

pub fn icon<'a, Message: 'a>(icon: Icon, side: f32, color: Color) -> Element<'a, Message> {
    svg(icon.handle())
        .width(side)
        .height(side)
        .style(move |_, _| svg::Style { color: Some(color) })
        .into()
}

pub fn muted(palette: Palette) -> impl Fn(&Theme) -> text::Style {
    move |_| text::Style {
        color: Some(palette.muted),
    }
}

/// The icon of a kind of device.
pub fn kind_icon(kind: Kind) -> Icon {
    match kind {
        Kind::ThisComputer => Icon::Laptop,
        Kind::Router => Icon::Router,
        Kind::Printer => Icon::Printer,
        Kind::Tv => Icon::Tv,
        Kind::Speaker => Icon::Speaker,
        Kind::Camera => Icon::Camera,
        Kind::Nas => Icon::Nas,
        Kind::Phone => Icon::Phone,
        Kind::Computer => Icon::Desktop,
        Kind::Server => Icon::Server,
        Kind::SmartHome => Icon::SmartHome,
        Kind::Unknown => Icon::Unknown,
    }
}

/// The app's own icon.
pub fn logo() -> svg::Handle {
    svg::Handle::from_memory(
        &include_bytes!(
            "../../../../packaging/icons/hicolor/scalable/apps/dev.samuelba.Hotaru.svg"
        )[..],
    )
}

pub const MONO: iced::Font = iced::Font::MONOSPACE;
