use std::fs;
use std::path::PathBuf;

pub const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    ((b as u32) << 16) | ((g as u32) << 8) | (r as u32)
}

pub fn r_of(c: u32) -> u8 {
    (c & 0xFF) as u8
}

pub fn g_of(c: u32) -> u8 {
    ((c >> 8) & 0xFF) as u8
}

pub fn b_of(c: u32) -> u8 {
    ((c >> 16) & 0xFF) as u8
}

pub fn to_argb(c: u32, alpha: u8) -> u32 {
    ((alpha as u32) << 24) | ((r_of(c) as u32) << 16) | ((g_of(c) as u32) << 8) | (b_of(c) as u32)
}

pub fn blend_color(a: u32, b: u32, t: f32) -> u32 {
    let t = t.clamp(0.0, 1.0);
    let mix = |x: u8, y: u8| -> u8 { (x as f32 + (y as f32 - x as f32) * t).round() as u8 };
    rgb(
        mix(r_of(a), r_of(b)),
        mix(g_of(a), g_of(b)),
        mix(b_of(a), b_of(b)),
    )
}

pub fn darken(c: u32, factor: f32) -> u32 {
    blend_color(c, rgb(0, 0, 0), factor)
}

pub fn lighten(c: u32, factor: f32) -> u32 {
    blend_color(c, rgb(255, 255, 255), factor)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UiLang {
    En,
    Fr,
}

impl UiLang {
    pub fn as_code(self) -> &'static str {
        match self {
            UiLang::En => "en",
            UiLang::Fr => "fr",
        }
    }
    pub fn from_code(s: &str) -> Self {
        if s.eq_ignore_ascii_case("fr") {
            UiLang::Fr
        } else {
            UiLang::En
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ThemePalette {
    pub is_light: bool,
    pub bg_top: u32,
    pub bg_mid: u32,
    pub bg_bot: u32,
    pub glow_tl: u32,
    pub glow_tr: u32,
    pub glow_br: u32,
    pub sidebar_bg: u32,
    pub sidebar_alpha: u8,
    pub card_bg: u32,
    pub card_alpha: u8,
    pub card_alt: u32,
    pub input_bg: u32,
    pub list_bg: u32,
    pub border: u32,
    pub border_alpha: u8,
    pub hover_bg: u32,
    pub pressed_bg: u32,
    pub accent: u32,
    pub accent_soft: u32,
    pub text: u32,
    pub text_soft: u32,
    pub muted: u32,
    pub safe: u32,
    pub cond: u32,
    pub user: u32,
    pub crit: u32,
}

impl ThemePalette {
    pub fn safe_row(&self, odd: bool) -> u32 {
        let base = if self.is_light {
            blend_color(self.list_bg, self.safe, 0.12)
        } else {
            blend_color(self.list_bg, self.safe, 0.11)
        };
        if odd {
            if self.is_light { darken(base, 0.03) } else { lighten(base, 0.03) }
        } else {
            base
        }
    }

    pub fn cond_row(&self, odd: bool) -> u32 {
        let base = blend_color(self.list_bg, self.cond, if self.is_light { 0.13 } else { 0.11 });
        if odd {
            if self.is_light { darken(base, 0.03) } else { lighten(base, 0.03) }
        } else {
            base
        }
    }

    pub fn user_row(&self, odd: bool) -> u32 {
        let base = blend_color(self.list_bg, self.user, if self.is_light { 0.12 } else { 0.10 });
        if odd {
            if self.is_light { darken(base, 0.03) } else { lighten(base, 0.03) }
        } else {
            base
        }
    }

    pub fn crit_row(&self, odd: bool) -> u32 {
        let base = blend_color(self.list_bg, self.crit, if self.is_light { 0.12 } else { 0.13 });
        if odd {
            if self.is_light { darken(base, 0.03) } else { lighten(base, 0.03) }
        } else {
            base
        }
    }

    pub fn selected_row(&self) -> u32 {
        blend_color(self.list_bg, self.accent, if self.is_light { 0.24 } else { 0.30 })
    }

    pub fn solid_card(&self) -> u32 {
        blend_color(self.bg_mid, self.card_bg, self.card_alpha as f32 / 255.0)
    }

    pub fn solid_sidebar(&self) -> u32 {
        blend_color(self.bg_top, self.sidebar_bg, self.sidebar_alpha as f32 / 255.0)
    }

    pub fn slot_color(&self, slot: usize) -> u32 {
        match slot {
            0 => self.bg_top,
            1 => self.border,
            2 => self.hover_bg,
            3 => self.pressed_bg,
            4 => self.accent,
            5 => self.text,
            _ => self.muted,
        }
    }

    pub fn set_slot_color(&mut self, slot: usize, color: u32) {
        match slot {
            0 => {
                self.bg_top = color;
                self.bg_mid = if self.is_light {
                    darken(color, 0.05)
                } else {
                    lighten(color, 0.06)
                };
                self.bg_bot = if self.is_light {
                    darken(color, 0.10)
                } else {
                    darken(color, 0.15)
                };
                self.list_bg = if self.is_light {
                    lighten(color, 0.04)
                } else {
                    blend_color(color, self.accent, 0.04)
                };
            }
            1 => self.border = color,
            2 => self.hover_bg = color,
            3 => self.pressed_bg = color,
            4 => {
                self.accent = color;
                self.accent_soft = lighten(color, 0.32);
            }
            5 => {
                self.text = color;
                self.text_soft = blend_color(color, self.bg_mid, 0.22);
            }
            _ => self.muted = color,
        }
    }
}

#[derive(Clone, Copy)]
pub struct ThemePreset {
    pub id: &'static str,
    pub name: &'static str,
    pub preview_window: u32,
    pub preview_bar: u32,
    pub preview_line: u32,
    pub preview_dots: [u32; 3],
    pub palette: ThemePalette,
}

pub const THEME_PRESETS: [ThemePreset; 10] = [
    // 0: Ocean Glass (default — closely matches the reference screenshot)
    ThemePreset {
        id: "ocean-glass",
        name: "Ocean Glass",
        preview_window: rgb(18, 26, 38),
        preview_bar: rgb(225, 236, 250),
        preview_line: rgb(118, 165, 212),
        preview_dots: [rgb(59, 130, 246), rgb(241, 245, 249), rgb(52, 211, 153)],
        palette: ThemePalette {
            is_light: false,
            bg_top: rgb(39, 49, 82),
            bg_mid: rgb(32, 62, 82),
            bg_bot: rgb(20, 42, 64),
            glow_tl: rgb(92, 102, 178),
            glow_tr: rgb(38, 126, 126),
            glow_br: rgb(28, 76, 128),
            sidebar_bg: rgb(42, 52, 86),
            sidebar_alpha: 195,
            card_bg: rgb(26, 39, 54),
            card_alpha: 145,
            card_alt: rgb(34, 52, 72),
            input_bg: rgb(28, 41, 60),
            list_bg: rgb(19, 28, 41),
            border: rgb(125, 160, 200),
            border_alpha: 72,
            hover_bg: rgb(58, 78, 118),
            pressed_bg: rgb(36, 54, 88),
            accent: rgb(59, 130, 246),
            accent_soft: rgb(147, 197, 253),
            text: rgb(242, 246, 252),
            text_soft: rgb(198, 212, 230),
            muted: rgb(154, 172, 196),
            safe: rgb(52, 211, 153),
            cond: rgb(251, 191, 36),
            user: rgb(125, 211, 252),
            crit: rgb(248, 113, 113),
        },
    },
    // 1: Normal
    ThemePreset {
        id: "normal",
        name: "Normal",
        preview_window: rgb(16, 18, 24),
        preview_bar: rgb(235, 240, 248),
        preview_line: rgb(118, 132, 156),
        preview_dots: [rgb(59, 130, 246), rgb(240, 244, 248), rgb(148, 163, 184)],
        palette: ThemePalette {
            is_light: false,
            bg_top: rgb(17, 21, 30),
            bg_mid: rgb(22, 28, 39),
            bg_bot: rgb(13, 17, 24),
            glow_tl: rgb(42, 58, 96),
            glow_tr: rgb(28, 52, 74),
            glow_br: rgb(20, 32, 52),
            sidebar_bg: rgb(21, 26, 36),
            sidebar_alpha: 235,
            card_bg: rgb(26, 33, 45),
            card_alpha: 215,
            card_alt: rgb(33, 42, 58),
            input_bg: rgb(20, 25, 34),
            list_bg: rgb(18, 22, 31),
            border: rgb(62, 76, 100),
            border_alpha: 120,
            hover_bg: rgb(42, 54, 76),
            pressed_bg: rgb(30, 39, 56),
            accent: rgb(59, 130, 246),
            accent_soft: rgb(147, 197, 253),
            text: rgb(238, 243, 250),
            text_soft: rgb(192, 205, 224),
            muted: rgb(136, 152, 176),
            safe: rgb(74, 222, 128),
            cond: rgb(251, 191, 36),
            user: rgb(125, 211, 252),
            crit: rgb(248, 113, 113),
        },
    },
    // 2: Terminal
    ThemePreset {
        id: "terminal",
        name: "Terminal",
        preview_window: rgb(10, 18, 12),
        preview_bar: rgb(187, 247, 208),
        preview_line: rgb(74, 222, 128),
        preview_dots: [rgb(34, 197, 94), rgb(187, 247, 208), rgb(22, 163, 74)],
        palette: ThemePalette {
            is_light: false,
            bg_top: rgb(10, 20, 14),
            bg_mid: rgb(12, 28, 18),
            bg_bot: rgb(8, 14, 10),
            glow_tl: rgb(22, 78, 42),
            glow_tr: rgb(16, 62, 46),
            glow_br: rgb(10, 40, 26),
            sidebar_bg: rgb(12, 24, 16),
            sidebar_alpha: 230,
            card_bg: rgb(14, 30, 20),
            card_alpha: 205,
            card_alt: rgb(20, 42, 28),
            input_bg: rgb(10, 22, 14),
            list_bg: rgb(9, 18, 12),
            border: rgb(52, 120, 74),
            border_alpha: 110,
            hover_bg: rgb(24, 58, 36),
            pressed_bg: rgb(16, 40, 24),
            accent: rgb(34, 197, 94),
            accent_soft: rgb(134, 239, 172),
            text: rgb(220, 252, 231),
            text_soft: rgb(168, 224, 186),
            muted: rgb(110, 162, 128),
            safe: rgb(74, 222, 128),
            cond: rgb(250, 204, 21),
            user: rgb(56, 189, 248),
            crit: rgb(248, 113, 113),
        },
    },
    // 3: Floating dock (deep indigo)
    ThemePreset {
        id: "floating-dock",
        name: "Floating Dock",
        preview_window: rgb(18, 19, 32),
        preview_bar: rgb(224, 231, 255),
        preview_line: rgb(129, 140, 248),
        preview_dots: [rgb(129, 140, 248), rgb(224, 231, 255), rgb(167, 139, 250)],
        palette: ThemePalette {
            is_light: false,
            bg_top: rgb(28, 26, 54),
            bg_mid: rgb(34, 34, 68),
            bg_bot: rgb(20, 20, 42),
            glow_tl: rgb(90, 76, 176),
            glow_tr: rgb(62, 86, 160),
            glow_br: rgb(48, 38, 118),
            sidebar_bg: rgb(30, 30, 58),
            sidebar_alpha: 205,
            card_bg: rgb(24, 25, 48),
            card_alpha: 165,
            card_alt: rgb(36, 38, 68),
            input_bg: rgb(22, 24, 44),
            list_bg: rgb(18, 19, 36),
            border: rgb(138, 142, 210),
            border_alpha: 80,
            hover_bg: rgb(58, 56, 108),
            pressed_bg: rgb(40, 40, 78),
            accent: rgb(129, 140, 248),
            accent_soft: rgb(199, 210, 254),
            text: rgb(240, 242, 255),
            text_soft: rgb(196, 200, 232),
            muted: rgb(146, 152, 192),
            safe: rgb(52, 211, 153),
            cond: rgb(251, 191, 36),
            user: rgb(125, 211, 252),
            crit: rgb(248, 113, 113),
        },
    },
    // 4: Ruby
    ThemePreset {
        id: "ruby",
        name: "Ruby",
        preview_window: rgb(34, 12, 20),
        preview_bar: rgb(255, 228, 234),
        preview_line: rgb(244, 114, 138),
        preview_dots: [rgb(244, 63, 94), rgb(255, 228, 234), rgb(251, 146, 160)],
        palette: ThemePalette {
            is_light: false,
            bg_top: rgb(46, 18, 28),
            bg_mid: rgb(58, 22, 34),
            bg_bot: rgb(28, 10, 16),
            glow_tl: rgb(132, 36, 62),
            glow_tr: rgb(96, 32, 68),
            glow_br: rgb(74, 20, 38),
            sidebar_bg: rgb(42, 16, 25),
            sidebar_alpha: 215,
            card_bg: rgb(38, 15, 24),
            card_alpha: 175,
            card_alt: rgb(56, 22, 36),
            input_bg: rgb(32, 12, 20),
            list_bg: rgb(26, 10, 16),
            border: rgb(186, 86, 110),
            border_alpha: 86,
            hover_bg: rgb(88, 30, 48),
            pressed_bg: rgb(62, 20, 34),
            accent: rgb(244, 63, 94),
            accent_soft: rgb(253, 164, 175),
            text: rgb(255, 241, 244),
            text_soft: rgb(232, 198, 206),
            muted: rgb(184, 134, 148),
            safe: rgb(52, 211, 153),
            cond: rgb(251, 191, 36),
            user: rgb(125, 211, 252),
            crit: rgb(252, 129, 129),
        },
    },
    // 5: Lagoon
    ThemePreset {
        id: "lagoon",
        name: "Lagoon",
        preview_window: rgb(10, 34, 38),
        preview_bar: rgb(207, 250, 254),
        preview_line: rgb(45, 212, 191),
        preview_dots: [rgb(20, 184, 166), rgb(207, 250, 254), rgb(56, 189, 248)],
        palette: ThemePalette {
            is_light: false,
            bg_top: rgb(14, 42, 48),
            bg_mid: rgb(16, 56, 62),
            bg_bot: rgb(10, 28, 34),
            glow_tl: rgb(24, 96, 104),
            glow_tr: rgb(22, 124, 120),
            glow_br: rgb(14, 68, 86),
            sidebar_bg: rgb(12, 36, 42),
            sidebar_alpha: 215,
            card_bg: rgb(12, 36, 42),
            card_alpha: 168,
            card_alt: rgb(20, 54, 62),
            input_bg: rgb(10, 30, 36),
            list_bg: rgb(9, 26, 32),
            border: rgb(74, 168, 172),
            border_alpha: 82,
            hover_bg: rgb(24, 72, 80),
            pressed_bg: rgb(16, 52, 58),
            accent: rgb(45, 212, 191),
            accent_soft: rgb(153, 246, 228),
            text: rgb(236, 254, 255),
            text_soft: rgb(186, 228, 232),
            muted: rgb(128, 176, 182),
            safe: rgb(52, 211, 153),
            cond: rgb(251, 191, 36),
            user: rgb(125, 211, 252),
            crit: rgb(248, 113, 113),
        },
    },
    // 6: Windows 11 Dark
    ThemePreset {
        id: "win11-dark",
        name: "Windows 11 Dark",
        preview_window: rgb(32, 32, 32),
        preview_bar: rgb(243, 243, 243),
        preview_line: rgb(150, 150, 150),
        preview_dots: [rgb(96, 205, 255), rgb(243, 243, 243), rgb(118, 118, 118)],
        palette: ThemePalette {
            is_light: false,
            bg_top: rgb(32, 32, 32),
            bg_mid: rgb(36, 36, 38),
            bg_bot: rgb(26, 26, 28),
            glow_tl: rgb(52, 56, 66),
            glow_tr: rgb(44, 54, 64),
            glow_br: rgb(38, 42, 48),
            sidebar_bg: rgb(28, 28, 30),
            sidebar_alpha: 240,
            card_bg: rgb(43, 43, 45),
            card_alpha: 230,
            card_alt: rgb(52, 52, 56),
            input_bg: rgb(30, 30, 32),
            list_bg: rgb(28, 28, 30),
            border: rgb(88, 88, 94),
            border_alpha: 120,
            hover_bg: rgb(62, 62, 66),
            pressed_bg: rgb(48, 48, 52),
            accent: rgb(96, 205, 255),
            accent_soft: rgb(176, 232, 255),
            text: rgb(245, 245, 247),
            text_soft: rgb(206, 206, 212),
            muted: rgb(152, 152, 160),
            safe: rgb(108, 203, 95),
            cond: rgb(252, 225, 0),
            user: rgb(96, 205, 255),
            crit: rgb(255, 153, 164),
        },
    },
    // 7: Oxid
    ThemePreset {
        id: "oxid",
        name: "Oxid",
        preview_window: rgb(34, 30, 28),
        preview_bar: rgb(245, 232, 220),
        preview_line: rgb(234, 138, 88),
        preview_dots: [rgb(249, 115, 22), rgb(245, 232, 220), rgb(59, 130, 246)],
        palette: ThemePalette {
            is_light: false,
            bg_top: rgb(38, 32, 28),
            bg_mid: rgb(46, 38, 32),
            bg_bot: rgb(26, 22, 20),
            glow_tl: rgb(108, 58, 34),
            glow_tr: rgb(68, 54, 48),
            glow_br: rgb(84, 42, 24),
            sidebar_bg: rgb(34, 28, 24),
            sidebar_alpha: 228,
            card_bg: rgb(40, 34, 30),
            card_alpha: 205,
            card_alt: rgb(56, 46, 40),
            input_bg: rgb(30, 24, 22),
            list_bg: rgb(26, 22, 20),
            border: rgb(146, 108, 82),
            border_alpha: 96,
            hover_bg: rgb(74, 56, 44),
            pressed_bg: rgb(54, 40, 32),
            accent: rgb(249, 115, 22),
            accent_soft: rgb(253, 186, 116),
            text: rgb(250, 242, 234),
            text_soft: rgb(220, 204, 190),
            muted: rgb(168, 146, 130),
            safe: rgb(74, 222, 128),
            cond: rgb(251, 191, 36),
            user: rgb(125, 211, 252),
            crit: rgb(248, 113, 113),
        },
    },
    // 8: Windows 11 Light
    ThemePreset {
        id: "win11-light",
        name: "Windows 11 Light",
        preview_window: rgb(246, 248, 252),
        preview_bar: rgb(28, 32, 42),
        preview_line: rgb(164, 174, 190),
        preview_dots: [rgb(0, 103, 192), rgb(28, 32, 42), rgb(148, 163, 184)],
        palette: ThemePalette {
            is_light: true,
            bg_top: rgb(236, 242, 250),
            bg_mid: rgb(242, 246, 252),
            bg_bot: rgb(226, 234, 246),
            glow_tl: rgb(206, 222, 248),
            glow_tr: rgb(198, 236, 234),
            glow_br: rgb(212, 224, 246),
            sidebar_bg: rgb(246, 249, 253),
            sidebar_alpha: 215,
            card_bg: rgb(255, 255, 255),
            card_alpha: 225,
            card_alt: rgb(238, 243, 250),
            input_bg: rgb(255, 255, 255),
            list_bg: rgb(252, 253, 255),
            border: rgb(186, 198, 218),
            border_alpha: 150,
            hover_bg: rgb(222, 233, 248),
            pressed_bg: rgb(202, 218, 240),
            accent: rgb(0, 103, 192),
            accent_soft: rgb(59, 130, 246),
            text: rgb(22, 28, 38),
            text_soft: rgb(62, 74, 92),
            muted: rgb(104, 118, 140),
            safe: rgb(16, 142, 72),
            cond: rgb(180, 112, 0),
            user: rgb(3, 105, 161),
            crit: rgb(190, 38, 46),
        },
    },
    // 9: Sakura
    ThemePreset {
        id: "sakura",
        name: "Sakura",
        preview_window: rgb(255, 240, 246),
        preview_bar: rgb(74, 26, 46),
        preview_line: rgb(219, 112, 147),
        preview_dots: [rgb(219, 39, 119), rgb(74, 26, 46), rgb(244, 114, 182)],
        palette: ThemePalette {
            is_light: true,
            bg_top: rgb(252, 236, 244),
            bg_mid: rgb(255, 244, 248),
            bg_bot: rgb(245, 224, 236),
            glow_tl: rgb(252, 206, 226),
            glow_tr: rgb(236, 214, 246),
            glow_br: rgb(250, 198, 220),
            sidebar_bg: rgb(255, 246, 250),
            sidebar_alpha: 215,
            card_bg: rgb(255, 252, 254),
            card_alpha: 225,
            card_alt: rgb(250, 232, 240),
            input_bg: rgb(255, 255, 255),
            list_bg: rgb(255, 250, 252),
            border: rgb(224, 178, 198),
            border_alpha: 155,
            hover_bg: rgb(248, 220, 234),
            pressed_bg: rgb(240, 200, 220),
            accent: rgb(219, 39, 119),
            accent_soft: rgb(244, 114, 182),
            text: rgb(58, 22, 38),
            text_soft: rgb(104, 54, 76),
            muted: rgb(148, 98, 118),
            safe: rgb(16, 142, 82),
            cond: rgb(180, 108, 0),
            user: rgb(14, 116, 144),
            crit: rgb(190, 34, 54),
        },
    },
];

pub fn preset_index_by_id(id: &str) -> usize {
    THEME_PRESETS
        .iter()
        .position(|p| p.id.eq_ignore_ascii_case(id))
        .unwrap_or(0)
}

#[derive(Clone)]
pub struct ThemeState {
    pub preset_idx: usize,
    pub palette: ThemePalette,
    pub lang: UiLang,
}

impl Default for ThemeState {
    fn default() -> Self {
        Self {
            preset_idx: 0,
            palette: THEME_PRESETS[0].palette,
            lang: UiLang::En,
        }
    }
}

fn config_path() -> Option<PathBuf> {
    let base = std::env::var_os("APPDATA")?;
    Some(PathBuf::from(base).join("WinRustCleaner").join("theme.ini"))
}

pub fn load_theme_state() -> ThemeState {
    let mut st = ThemeState::default();
    let Some(path) = config_path() else {
        return st;
    };
    let Ok(raw) = fs::read_to_string(path) else {
        return st;
    };
    for line in raw.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "preset" => {
                let idx = preset_index_by_id(val);
                st.preset_idx = idx;
                st.palette = THEME_PRESETS[idx].palette;
            }
            "lang" => st.lang = UiLang::from_code(val),
            "bg_top" => if let Some(c) = parse_hex_color(val) { st.palette.set_slot_color(0, c); },
            "border" => if let Some(c) = parse_hex_color(val) { st.palette.set_slot_color(1, c); },
            "hover" => if let Some(c) = parse_hex_color(val) { st.palette.set_slot_color(2, c); },
            "pressed" => if let Some(c) = parse_hex_color(val) { st.palette.set_slot_color(3, c); },
            "accent" => if let Some(c) = parse_hex_color(val) { st.palette.set_slot_color(4, c); },
            "text" => if let Some(c) = parse_hex_color(val) { st.palette.set_slot_color(5, c); },
            "muted" => if let Some(c) = parse_hex_color(val) { st.palette.set_slot_color(6, c); },
            _ => {}
        }
    }
    st
}

pub fn save_theme_state(st: &ThemeState) {
    let Some(path) = config_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let content = format!(
        "preset={}\nlang={}\nbg_top={}\nborder={}\nhover={}\npressed={}\naccent={}\ntext={}\nmuted={}\n",
        THEME_PRESETS[st.preset_idx].id,
        st.lang.as_code(),
        fmt_hex_color(st.palette.slot_color(0)),
        fmt_hex_color(st.palette.slot_color(1)),
        fmt_hex_color(st.palette.slot_color(2)),
        fmt_hex_color(st.palette.slot_color(3)),
        fmt_hex_color(st.palette.slot_color(4)),
        fmt_hex_color(st.palette.slot_color(5)),
        fmt_hex_color(st.palette.slot_color(6)),
    );
    let _ = fs::write(path, content);
}

fn fmt_hex_color(c: u32) -> String {
    format!("#{:02X}{:02X}{:02X}", r_of(c), g_of(c), b_of(c))
}

fn parse_hex_color(s: &str) -> Option<u32> {
    let h = s.strip_prefix('#').unwrap_or(s);
    if h.len() != 6 {
        return None;
    }
    let r = u8::from_str_radix(&h[0..2], 16).ok()?;
    let g = u8::from_str_radix(&h[2..4], 16).ok()?;
    let b = u8::from_str_radix(&h[4..6], 16).ok()?;
    Some(rgb(r, g, b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hex_roundtrip() {
        let c = rgb(59, 130, 246);
        assert_eq!(parse_hex_color(&fmt_hex_color(c)), Some(c));
        assert_eq!(preset_index_by_id("ocean-glass"), 0);
        assert_eq!(preset_index_by_id("sakura"), 9);
    }
}
