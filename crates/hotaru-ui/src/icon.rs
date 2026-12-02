//! Line icons from Lucide (ISC), drawn in the current text or accent color.

use iced::widget::svg;

macro_rules! icons {
    ($($name:ident => $file:literal,)*) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum Icon {
            $($name,)*
        }

        impl Icon {
            pub const ALL: &[Icon] = &[$(Icon::$name,)*];

            const fn bytes(self) -> &'static [u8] {
                match self {
                    $(Icon::$name => include_bytes!(concat!("../../../assets/icons/", $file, ".svg")),)*
                }
            }
        }
    };
}

icons! {
    Scan => "radar",
    Stop => "square",
    Play => "play",
    Star => "star",
    Bookmark => "bookmark",
    Settings => "settings",
    Tune => "sliders-horizontal",
    Light => "sun",
    Dark => "moon",
    Export => "download",
    Import => "file-up",
    Copy => "copy",
    Close => "x",
    Done => "check",
    Search => "search",
    Network => "network",
    Wifi => "wifi",
    Router => "router",
    Printer => "printer",
    Server => "server",
    Nas => "hard-drive",
    Camera => "cctv",
    Tv => "tv",
    Cast => "cast",
    Phone => "smartphone",
    Desktop => "monitor",
    Laptop => "laptop",
    Unknown => "circle-help",
    Browser => "globe",
    Terminal => "terminal",
    Folder => "folder-open",
    RemoteDesktop => "screen-share",
    Power => "power",
    Activity => "activity",
    History => "history",
    Compare => "arrow-left-right",
    Delete => "trash-2",
    Plus => "plus",
    Left => "chevron-left",
    Right => "chevron-right",
    Down => "chevron-down",
    Up => "chevron-up",
    Sidebar => "panel-left",
    Refresh => "refresh-cw",
    Tag => "tag",
    External => "external-link",
    Info => "info",
    Warning => "triangle-alert",
    New => "sparkles",
    Sort => "arrow-up-down",
    Secure => "shield-check",
    Lock => "lock",
    Keyboard => "keyboard",
    Alive => "circle-dot",
    Dead => "circle",
    Speaker => "speaker",
    SmartHome => "house-wifi",
    SortUp => "arrow-up",
    SortDown => "arrow-down",
    Gone => "circle-x",
    Ok => "circle-check",
    Clock => "clock",
}

impl Icon {
    pub fn handle(self) -> svg::Handle {
        svg::Handle::from_memory(self.bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_icon_is_an_svg() {
        for icon in Icon::ALL {
            let text = std::str::from_utf8(icon.bytes()).unwrap();
            assert!(text.contains("<svg"), "{icon:?}");
            let _ = icon.handle();
        }
    }
}
