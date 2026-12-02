//! Hotaru's controls: flat icon buttons, segmented pills, chips and the panels they sit on.

use iced::overlay::menu;
use iced::widget::{button, container, pick_list, row, svg, text, tooltip};
use iced::{Background, Border, Color, Element, Length, Shadow, Vector};

use crate::icon::Icon;
use crate::{Palette, radius, space};

const ICON: f32 = 18.0;
/// The side of a square control.
pub const CONTROL: f32 = 34.0;
/// The side of a square control in a status bar.
const SMALL: f32 = 22.0;
const SMALL_ICON: f32 = 14.0;

/// The panel of a floating toolbar.
pub fn floating(palette: Palette) -> impl Fn(&iced::Theme) -> container::Style {
    move |_| container::Style {
        text_color: Some(palette.text),
        background: Some(Background::Color(palette.surface[0].scale_alpha(0.96))),
        border: Border {
            color: palette.border,
            width: 1.0,
            radius: radius::FLOATING.into(),
        },
        shadow: Shadow {
            color: Color::BLACK.scale_alpha(0.35),
            offset: Vector::new(0.0, 8.0),
            blur_radius: 24.0,
        },
        snap: true,
    }
}

/// A square button with an icon, highlighted while `active`.
pub fn icon_button<'a, Message: Clone + 'a>(
    icon: Icon,
    label: &'a str,
    palette: Palette,
    active: bool,
    on_press: Option<Message>,
) -> Element<'a, Message> {
    square_button(icon, label, palette, active, on_press, CONTROL, ICON)
}

/// A small square button with an icon, for a status bar.
pub fn small_icon_button<'a, Message: Clone + 'a>(
    icon: Icon,
    label: &'a str,
    palette: Palette,
    on_press: Option<Message>,
) -> Element<'a, Message> {
    square_button(icon, label, palette, false, on_press, SMALL, SMALL_ICON)
}

/// A small square button with an icon, highlighted while `active`.
pub fn small_icon_toggle<'a, Message: Clone + 'a>(
    icon: Icon,
    label: &'a str,
    palette: Palette,
    active: bool,
    on_press: Option<Message>,
) -> Element<'a, Message> {
    square_button(icon, label, palette, active, on_press, SMALL, SMALL_ICON)
}

fn square_button<'a, Message: Clone + 'a>(
    icon: Icon,
    label: &'a str,
    palette: Palette,
    active: bool,
    on_press: Option<Message>,
    side: f32,
    icon_side: f32,
) -> Element<'a, Message> {
    let tint = if active {
        palette.on_accent
    } else {
        palette.text
    };
    let glyph = svg(icon.handle())
        .width(icon_side)
        .height(icon_side)
        .style(move |_, _| svg::Style { color: Some(tint) });
    let control = button(container(glyph).center(Length::Fill))
        .width(side)
        .height(side)
        .padding(0)
        .on_press_maybe(on_press)
        .style(ghost(palette, active.then_some(palette.accent)));
    hint(control.into(), label, palette)
}

/// The look of a flat button: bare until hovered or pressed, and filled with `selected` while it
/// is the chosen one.
pub fn ghost(
    palette: Palette,
    selected: Option<Color>,
) -> impl Fn(&iced::Theme, button::Status) -> button::Style {
    move |_, status| {
        let background = match (selected, status) {
            (Some(selected), _) => Some(selected),
            (None, button::Status::Hovered) => Some(palette.surface[1]),
            (None, button::Status::Pressed) => Some(palette.surface[2]),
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

/// A labeled button for the main action.
pub fn primary_button<'a, Message: Clone + 'a>(
    icon: Icon,
    label: &'a str,
    palette: Palette,
    on_press: Message,
) -> Element<'a, Message> {
    let glyph = svg(icon.handle())
        .width(ICON)
        .height(ICON)
        .style(move |_, _| svg::Style {
            color: Some(palette.on_accent),
        });
    button(
        container(
            row![glyph, text(label).size(14)]
                .spacing(space::S)
                .align_y(iced::Alignment::Center),
        )
        .center_y(Length::Fill),
    )
    .height(CONTROL)
    .padding([0.0, space::M])
    .on_press(on_press)
    .style(move |_, status| {
        let background = match status {
            button::Status::Hovered => mix(palette.accent, Color::WHITE, 0.12),
            button::Status::Pressed => mix(palette.accent, Color::BLACK, 0.12),
            _ => palette.accent,
        };
        button::Style {
            background: Some(Background::Color(background)),
            text_color: palette.on_accent,
            border: Border {
                radius: radius::CONTROL.into(),
                ..Border::default()
            },
            shadow: Shadow::default(),
            snap: true,
        }
    })
    .into()
}

/// A labeled button for a choice beside the main one.
pub fn secondary_button<'a, Message: Clone + 'a>(
    label: impl iced::widget::text::IntoFragment<'a>,
    palette: Palette,
    on_press: Message,
) -> Element<'a, Message> {
    button(container(text(label).size(14)).center_y(Length::Fill))
        .height(CONTROL)
        .padding([0.0, space::M])
        .on_press(on_press)
        .style(move |_, status| button::Style {
            background: Some(Background::Color(match status {
                button::Status::Hovered => palette.surface[2],
                _ => palette.surface[1],
            })),
            text_color: palette.text,
            border: Border {
                color: palette.border,
                width: 1.0,
                radius: radius::CONTROL.into(),
            },
            shadow: Shadow::default(),
            snap: true,
        })
        .into()
}

/// One option of a segmented control.
pub fn pill<'a, Message: Clone + 'a>(
    label: &'a str,
    selected: bool,
    palette: Palette,
    on_press: Message,
) -> Element<'a, Message> {
    button(text(label).size(13))
        .padding([space::XS + 2.0, space::M])
        .on_press(on_press)
        .style(move |_, status| button::Style {
            background: match (selected, status) {
                (true, _) => Some(Background::Color(palette.surface[2])),
                (false, button::Status::Hovered) => Some(Background::Color(palette.surface[1])),
                _ => None,
            },
            text_color: if selected {
                palette.text
            } else {
                palette.muted
            },
            border: Border {
                radius: radius::PILL.into(),
                ..Border::default()
            },
            shadow: Shadow::default(),
            snap: true,
        })
        .into()
}

/// A small drop-down list of `options`, showing `selected`, for a status bar. It is as wide as
/// its widest option or `room_for`, the widest label `selected` may show that is not an option.
pub fn small_pick_list<'a, T, Message>(
    options: Vec<T>,
    selected: T,
    room_for: &'a str,
    palette: Palette,
    on_select: impl Fn(T) -> Message + 'a,
) -> Element<'a, Message>
where
    T: ToString + PartialEq + Clone + 'a,
    Message: Clone + 'a,
{
    // The list makes room for its placeholder, which never shows while something is selected.
    pick_list(options, Some(selected), on_select)
        .placeholder(room_for)
        .text_size(12)
        .padding([2.0, space::S])
        .style(move |_, status| pick_list::Style {
            text_color: palette.text,
            placeholder_color: palette.muted,
            handle_color: palette.muted,
            background: Background::Color(match status {
                pick_list::Status::Active => palette.surface[0],
                _ => palette.surface[1],
            }),
            border: Border {
                color: palette.border,
                width: 1.0,
                radius: radius::CONTROL.into(),
            },
        })
        .menu_style(move |_| menu::Style {
            background: Background::Color(palette.surface[1]),
            border: Border {
                color: palette.border,
                width: 1.0,
                radius: radius::CONTROL.into(),
            },
            text_color: palette.text,
            selected_text_color: palette.on_accent,
            selected_background: Background::Color(palette.accent),
            shadow: Shadow::default(),
        })
        .into()
}

/// A thin vertical divider between groups of controls.
pub fn divider<'a, Message: 'a>(palette: Palette) -> Element<'a, Message> {
    container(text(""))
        .width(1)
        .height(20)
        .style(move |_| container::Style {
            background: Some(Background::Color(palette.border)),
            ..container::Style::default()
        })
        .into()
}

/// Shows `label` above `content` while the pointer rests on it.
pub fn hint<'a, Message: 'a>(
    content: Element<'a, Message>,
    label: &'a str,
    palette: Palette,
) -> Element<'a, Message> {
    tooltip(
        content,
        container(text(label).size(12))
            .padding([space::XS, space::S])
            .style(move |_| container::Style {
                text_color: Some(palette.text),
                background: Some(Background::Color(palette.surface[2])),
                border: Border {
                    radius: radius::CONTROL.into(),
                    ..Border::default()
                },
                ..container::Style::default()
            }),
        tooltip::Position::Top,
    )
    .gap(space::S)
    .into()
}

/// `a` moved `amount` of the way towards `b`.
pub fn mix(a: Color, b: Color, amount: f32) -> Color {
    Color {
        r: a.r + (b.r - a.r) * amount,
        g: a.g + (b.g - a.g) * amount,
        b: a.b + (b.b - a.b) * amount,
        a: a.a + (b.a - a.a) * amount,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ghosts_show_only_when_hovered_pressed_or_selected() {
        let palette = Palette::DARK;
        let theme = iced::Theme::Dark;
        let background = |selected, status| ghost(palette, selected)(&theme, status).background;
        assert_eq!(background(None, button::Status::Active), None);
        assert_eq!(
            background(None, button::Status::Hovered),
            Some(Background::Color(palette.surface[1]))
        );
        assert_eq!(
            background(None, button::Status::Pressed),
            Some(Background::Color(palette.surface[2]))
        );
        assert_eq!(
            background(Some(palette.accent), button::Status::Hovered),
            Some(Background::Color(palette.accent))
        );
    }

    #[test]
    fn every_control_builds_in_both_schemes() {
        for palette in [Palette::DARK, Palette::LIGHT] {
            let theme = iced::Theme::Dark;
            let _: Element<'_, ()> = icon_button(Icon::Scan, "Scan", palette, true, Some(()));
            let _: Element<'_, ()> = small_icon_button(Icon::Copy, "Copy", palette, None);
            let _: Element<'_, ()> = primary_button(Icon::Scan, "Scan", palette, ());
            let _: Element<'_, ()> = secondary_button("Cancel", palette, ());
            let _: Element<'_, ()> = pill("Up", true, palette, ());
            let _: Element<'_, ()> = small_pick_list(vec![1, 2], 1, "10", palette, |_| ());
            let _: Element<'_, ()> = divider(palette);
            let panel = floating(palette)(&theme);
            assert_eq!(panel.text_color, Some(palette.text));
        }
    }

    #[test]
    fn mixing_moves_between_colors() {
        assert_eq!(mix(Color::BLACK, Color::WHITE, 0.0), Color::BLACK);
        assert_eq!(mix(Color::BLACK, Color::WHITE, 1.0), Color::WHITE);
        let half = mix(Color::BLACK, Color::WHITE, 0.5);
        assert!((half.r - 0.5).abs() < f32::EPSILON);
    }
}
