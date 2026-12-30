#![allow(non_camel_case_types)]
#![allow(non_snake_case)]

use crate::theme::{lighten, to_argb, ThemePalette};
use std::ffi::c_void;
use std::ptr;

const SMOOTHING_MODE_ANTI_ALIAS: i32 = 4;
const PIXEL_OFFSET_MODE_HIGH_QUALITY: i32 = 2;
const FILL_MODE_ALTERNATE: i32 = 0;
const UNIT_PIXEL: i32 = 2;
const WRAP_MODE_TILE_FLIP_XY: i32 = 3;
const LINEAR_GRADIENT_MODE_HORIZONTAL: i32 = 0;
const LINEAR_GRADIENT_MODE_FORWARD_DIAGONAL: i32 = 2;
const CC_RGBINIT: u32 = 0x0000_0001;
const CC_FULLOPEN: u32 = 0x0000_0002;

#[repr(C)]
struct GdiplusStartupInput {
    GdiplusVersion: u32,
    DebugEventCallback: *const c_void,
    SuppressBackgroundThread: i32,
    SuppressExternalCodecs: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GpRect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GpPoint {
    pub x: i32,
    pub y: i32,
}

#[repr(C)]
struct CHOOSECOLORW {
    lStructSize: u32,
    hwndOwner: isize,
    hInstance: isize,
    rgbResult: u32,
    lpCustColors: *mut u32,
    Flags: u32,
    lCustData: isize,
    lpfnHook: *const c_void,
    lpTemplateName: *const u16,
}

#[link(name = "gdiplus")]
extern "system" {
    fn GdiplusStartup(
        token: *mut usize,
        input: *const GdiplusStartupInput,
        output: *mut c_void,
    ) -> i32;
    fn GdiplusShutdown(token: usize);
    fn GdipCreateFromHDC(hdc: isize, graphics: *mut *mut c_void) -> i32;
    fn GdipDeleteGraphics(graphics: *mut c_void) -> i32;
    fn GdipSetSmoothingMode(graphics: *mut c_void, mode: i32) -> i32;
    fn GdipSetPixelOffsetMode(graphics: *mut c_void, mode: i32) -> i32;
    fn GdipCreateSolidFill(color: u32, brush: *mut *mut c_void) -> i32;
    fn GdipDeleteBrush(brush: *mut c_void) -> i32;
    fn GdipCreateLineBrushFromRectI(
        rect: *const GpRect,
        color1: u32,
        color2: u32,
        mode: i32,
        wrap_mode: i32,
        line_gradient: *mut *mut c_void,
    ) -> i32;
    fn GdipCreatePath(fill_mode: i32, path: *mut *mut c_void) -> i32;
    fn GdipDeletePath(path: *mut c_void) -> i32;
    fn GdipClosePathFigure(path: *mut c_void) -> i32;
    fn GdipAddPathArcI(
        path: *mut c_void,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        start_angle: f32,
        sweep_angle: f32,
    ) -> i32;
    fn GdipAddPathEllipseI(path: *mut c_void, x: i32, y: i32, width: i32, height: i32) -> i32;
    fn GdipCreatePathGradientFromPath(path: *const c_void, poly_gradient: *mut *mut c_void) -> i32;
    fn GdipSetPathGradientCenterColor(brush: *mut c_void, color: u32) -> i32;
    fn GdipSetPathGradientSurroundColorsWithCount(
        brush: *mut c_void,
        colors: *const u32,
        count: *mut i32,
    ) -> i32;
    fn GdipSetPathGradientPresetBlend(
        brush: *mut c_void,
        blend: *const u32,
        positions: *const f32,
        count: i32,
    ) -> i32;
    fn GdipCreatePen1(color: u32, width: f32, unit: i32, pen: *mut *mut c_void) -> i32;
    fn GdipDeletePen(pen: *mut c_void) -> i32;
    fn GdipFillPath(graphics: *mut c_void, brush: *mut c_void, path: *mut c_void) -> i32;
    fn GdipDrawPath(graphics: *mut c_void, pen: *mut c_void, path: *mut c_void) -> i32;
    fn GdipFillRectangleI(
        graphics: *mut c_void,
        brush: *mut c_void,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
    ) -> i32;
    fn GdipDrawRectangleI(
        graphics: *mut c_void,
        pen: *mut c_void,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
    ) -> i32;
    fn GdipFillEllipseI(
        graphics: *mut c_void,
        brush: *mut c_void,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
    ) -> i32;
    fn GdipDrawEllipseI(
        graphics: *mut c_void,
        pen: *mut c_void,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
    ) -> i32;
    fn GdipDrawLineI(graphics: *mut c_void, pen: *mut c_void, x1: i32, y1: i32, x2: i32, y2: i32)
        -> i32;
    fn GdipDrawPolygonI(
        graphics: *mut c_void,
        pen: *mut c_void,
        points: *const GpPoint,
        count: i32,
    ) -> i32;
}

#[link(name = "comdlg32")]
extern "system" {
    fn ChooseColorW(lpcc: *mut CHOOSECOLORW) -> i32;
}

pub struct GdiplusSession {
    token: usize,
}

impl GdiplusSession {
    pub fn start() -> Self {
        let input = GdiplusStartupInput {
            GdiplusVersion: 1,
            DebugEventCallback: ptr::null(),
            SuppressBackgroundThread: 0,
            SuppressExternalCodecs: 0,
        };
        let mut token: usize = 0;
        unsafe {
            let _ = GdiplusStartup(&mut token, &input, ptr::null_mut());
        }
        Self { token }
    }
}

impl Drop for GdiplusSession {
    fn drop(&mut self) {
        if self.token != 0 {
            unsafe {
                GdiplusShutdown(self.token);
            }
        }
    }
}

pub struct GpCanvas {
    g: *mut c_void,
}

impl GpCanvas {
    pub unsafe fn from_hdc(hdc: isize) -> Option<Self> {
        let mut g: *mut c_void = ptr::null_mut();
        if GdipCreateFromHDC(hdc, &mut g) != 0 || g.is_null() {
            return None;
        }
        GdipSetSmoothingMode(g, SMOOTHING_MODE_ANTI_ALIAS);
        GdipSetPixelOffsetMode(g, PIXEL_OFFSET_MODE_HIGH_QUALITY);
        Some(Self { g })
    }

    unsafe fn round_path(x: i32, y: i32, w: i32, h: i32, r: i32) -> *mut c_void {
        let mut path: *mut c_void = ptr::null_mut();
        if GdipCreatePath(FILL_MODE_ALTERNATE, &mut path) != 0 || path.is_null() {
            return ptr::null_mut();
        }
        let max_r = (w.min(h) / 2).max(0);
        let rad = r.clamp(0, max_r);
        let d = rad * 2;
        if d <= 0 {
            GdipAddPathArcI(path, x, y, 1, 1, 180.0, 90.0);
            GdipAddPathArcI(path, x + w - 1, y, 1, 1, 270.0, 90.0);
            GdipAddPathArcI(path, x + w - 1, y + h - 1, 1, 1, 0.0, 90.0);
            GdipAddPathArcI(path, x, y + h - 1, 1, 1, 90.0, 90.0);
        } else {
            GdipAddPathArcI(path, x, y, d, d, 180.0, 90.0);
            GdipAddPathArcI(path, x + w - d, y, d, d, 270.0, 90.0);
            GdipAddPathArcI(path, x + w - d, y + h - d, d, d, 0.0, 90.0);
            GdipAddPathArcI(path, x, y + h - d, d, d, 90.0, 90.0);
        }
        GdipClosePathFigure(path);
        path
    }

    pub unsafe fn fill_rect_argb(&self, x: i32, y: i32, w: i32, h: i32, argb: u32) {
        if w <= 0 || h <= 0 {
            return;
        }
        let mut br: *mut c_void = ptr::null_mut();
        if GdipCreateSolidFill(argb, &mut br) == 0 && !br.is_null() {
            GdipFillRectangleI(self.g, br, x, y, w, h);
            GdipDeleteBrush(br);
        }
    }

    pub unsafe fn fill_round_rect(
        &self,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        r: i32,
        fill_argb: u32,
    ) {
        if w <= 1 || h <= 1 {
            return;
        }
        let path = Self::round_path(x, y, w, h, r);
        if path.is_null() {
            return;
        }
        let mut br: *mut c_void = ptr::null_mut();
        if GdipCreateSolidFill(fill_argb, &mut br) == 0 && !br.is_null() {
            GdipFillPath(self.g, br, path);
            GdipDeleteBrush(br);
        }
        GdipDeletePath(path);
    }

    pub unsafe fn draw_round_rect(
        &self,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        r: i32,
        stroke_argb: u32,
        stroke_w: f32,
    ) {
        if w <= 1 || h <= 1 {
            return;
        }
        let path = Self::round_path(x, y, w, h, r);
        if path.is_null() {
            return;
        }
        let mut pen: *mut c_void = ptr::null_mut();
        if GdipCreatePen1(stroke_argb, stroke_w, UNIT_PIXEL, &mut pen) == 0 && !pen.is_null() {
            GdipDrawPath(self.g, pen, path);
            GdipDeletePen(pen);
        }
        GdipDeletePath(path);
    }

    pub unsafe fn fill_draw_round_rect(
        &self,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        r: i32,
        fill_argb: u32,
        stroke_argb: u32,
        stroke_w: f32,
    ) {
        if w <= 1 || h <= 1 {
            return;
        }
        let path = Self::round_path(x, y, w, h, r);
        if path.is_null() {
            return;
        }
        let mut br: *mut c_void = ptr::null_mut();
        if GdipCreateSolidFill(fill_argb, &mut br) == 0 && !br.is_null() {
            GdipFillPath(self.g, br, path);
            GdipDeleteBrush(br);
        }
        let mut pen: *mut c_void = ptr::null_mut();
        if GdipCreatePen1(stroke_argb, stroke_w, UNIT_PIXEL, &mut pen) == 0 && !pen.is_null() {
            GdipDrawPath(self.g, pen, path);
            GdipDeletePen(pen);
        }
        GdipDeletePath(path);
    }

    pub unsafe fn fill_round_grad_h(
        &self,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        r: i32,
        c1_argb: u32,
        c2_argb: u32,
        stroke_argb: Option<u32>,
    ) {
        if w <= 1 || h <= 1 {
            return;
        }
        let path = Self::round_path(x, y, w, h, r);
        if path.is_null() {
            return;
        }
        let rc = GpRect {
            x,
            y,
            width: w,
            height: h,
        };
        let mut br: *mut c_void = ptr::null_mut();
        if GdipCreateLineBrushFromRectI(
            &rc,
            c1_argb,
            c2_argb,
            LINEAR_GRADIENT_MODE_HORIZONTAL,
            WRAP_MODE_TILE_FLIP_XY,
            &mut br,
        ) == 0
            && !br.is_null()
        {
            GdipFillPath(self.g, br, path);
            GdipDeleteBrush(br);
        }
        if let Some(sc) = stroke_argb {
            let mut pen: *mut c_void = ptr::null_mut();
            if GdipCreatePen1(sc, 1.0, UNIT_PIXEL, &mut pen) == 0 && !pen.is_null() {
                GdipDrawPath(self.g, pen, path);
                GdipDeletePen(pen);
            }
        }
        GdipDeletePath(path);
    }

    pub unsafe fn fill_linear_grad_diag(
        &self,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        c1_argb: u32,
        c2_argb: u32,
    ) {
        if w <= 0 || h <= 0 {
            return;
        }
        let rc = GpRect {
            x,
            y,
            width: w,
            height: h,
        };
        let mut br: *mut c_void = ptr::null_mut();
        if GdipCreateLineBrushFromRectI(
            &rc,
            c1_argb,
            c2_argb,
            LINEAR_GRADIENT_MODE_FORWARD_DIAGONAL,
            WRAP_MODE_TILE_FLIP_XY,
            &mut br,
        ) == 0
            && !br.is_null()
        {
            GdipFillRectangleI(self.g, br, x, y, w, h);
            GdipDeleteBrush(br);
        }
    }

    pub unsafe fn fill_radial_glow(&self, cx: i32, cy: i32, rx: i32, ry: i32, center_argb: u32) {
        if rx <= 2 || ry <= 2 {
            return;
        }
        let mut path: *mut c_void = ptr::null_mut();
        if GdipCreatePath(FILL_MODE_ALTERNATE, &mut path) != 0 || path.is_null() {
            return;
        }
        GdipAddPathEllipseI(path, cx - rx, cy - ry, rx * 2, ry * 2);
        let mut br: *mut c_void = ptr::null_mut();
        if GdipCreatePathGradientFromPath(path, &mut br) == 0 && !br.is_null() {
            let rgb_only = center_argb & 0x00FF_FFFF;
            let a = (center_argb >> 24) as f32;
            GdipSetPathGradientCenterColor(br, center_argb);
            let mut cnt: i32 = 1;
            GdipSetPathGradientSurroundColorsWithCount(br, &rgb_only, &mut cnt);
            // Smoothstep multi-stop falloff from edge (0.0) to center (1.0)
            let colors = [
                rgb_only,
                (((a * 0.14).round() as u32) << 24) | rgb_only,
                (((a * 0.50).round() as u32) << 24) | rgb_only,
                center_argb,
            ];
            let positions = [0.0f32, 0.34, 0.68, 1.0];
            GdipSetPathGradientPresetBlend(br, colors.as_ptr(), positions.as_ptr(), 4);
            GdipFillPath(self.g, br, path);
            GdipDeleteBrush(br);
        }
        GdipDeletePath(path);
    }

    pub unsafe fn fill_circle(&self, cx: i32, cy: i32, r: i32, fill_argb: u32) {
        if r <= 0 {
            return;
        }
        let mut br: *mut c_void = ptr::null_mut();
        if GdipCreateSolidFill(fill_argb, &mut br) == 0 && !br.is_null() {
            GdipFillEllipseI(self.g, br, cx - r, cy - r, r * 2, r * 2);
            GdipDeleteBrush(br);
        }
    }

    pub unsafe fn draw_circle(&self, cx: i32, cy: i32, r: i32, stroke_argb: u32, stroke_w: f32) {
        if r <= 0 {
            return;
        }
        let mut pen: *mut c_void = ptr::null_mut();
        if GdipCreatePen1(stroke_argb, stroke_w, UNIT_PIXEL, &mut pen) == 0 && !pen.is_null() {
            GdipDrawEllipseI(self.g, pen, cx - r, cy - r, r * 2, r * 2);
            GdipDeletePen(pen);
        }
    }

    pub unsafe fn draw_line(&self, x1: i32, y1: i32, x2: i32, y2: i32, argb: u32, w: f32) {
        let mut pen: *mut c_void = ptr::null_mut();
        if GdipCreatePen1(argb, w, UNIT_PIXEL, &mut pen) == 0 && !pen.is_null() {
            GdipDrawLineI(self.g, pen, x1, y1, x2, y2);
            GdipDeletePen(pen);
        }
    }

    pub unsafe fn draw_rect_stroke(&self, x: i32, y: i32, w: i32, h: i32, argb: u32, sw: f32) {
        let mut pen: *mut c_void = ptr::null_mut();
        if GdipCreatePen1(argb, sw, UNIT_PIXEL, &mut pen) == 0 && !pen.is_null() {
            GdipDrawRectangleI(self.g, pen, x, y, w, h);
            GdipDeletePen(pen);
        }
    }

    pub unsafe fn draw_polygon(&self, pts: &[GpPoint], argb: u32, sw: f32) {
        let mut pen: *mut c_void = ptr::null_mut();
        if GdipCreatePen1(argb, sw, UNIT_PIXEL, &mut pen) == 0 && !pen.is_null() {
            GdipDrawPolygonI(self.g, pen, pts.as_ptr(), pts.len() as i32);
            GdipDeletePen(pen);
        }
    }

    pub unsafe fn draw_ambient_backdrop(&self, w: i32, h: i32, t: &ThemePalette) {
        self.fill_linear_grad_diag(0, 0, w, h, to_argb(t.bg_top, 255), to_argb(t.bg_bot, 255));
        let alpha_tl = if t.is_light { 112 } else { 104 };
        let alpha_tr = if t.is_light { 122 } else { 118 };
        let alpha_br = if t.is_light { 86 } else { 82 };
        self.fill_radial_glow(w / 5, h / 6, (w * 3) / 5, (h * 3) / 5, to_argb(t.glow_tl, alpha_tl));
        self.fill_radial_glow(
            (w * 4) / 5,
            h / 5,
            (w * 2) / 3,
            (h * 3) / 4,
            to_argb(t.glow_tr, alpha_tr),
        );
        self.fill_radial_glow(
            (w * 3) / 5,
            (h * 7) / 8,
            (w * 3) / 5,
            (h * 3) / 5,
            to_argb(t.glow_br, alpha_br),
        );
    }

    pub unsafe fn draw_brand_mark(&self, x: i32, y: i32, size: i32, accent: u32, circle: bool) {
        let c1 = to_argb(lighten(accent, 0.25), 255);
        let c2 = to_argb(accent, 255);
        if circle {
            self.fill_circle(x + size / 2, y + size / 2, size / 2, c2);
            self.draw_circle(
                x + size / 2,
                y + size / 2,
                size / 2,
                to_argb(lighten(accent, 0.45), 140),
                1.0,
            );
        } else {
            self.fill_round_grad_h(
                x,
                y,
                size,
                size,
                size / 3,
                c1,
                c2,
                Some(to_argb(lighten(accent, 0.45), 150)),
            );
        }
        // Crisp stylized geometric "W"
        let white = to_argb(0x00FF_FFFF, 245);
        let (pad, y_top, y_bot, y_mid) = if circle {
            (
                (size * 28) / 100,
                y + (size * 36) / 100,
                y + (size * 68) / 100,
                y + (size * 49) / 100,
            )
        } else {
            (
                (size * 26) / 100,
                y + (size * 33) / 100,
                y + (size * 70) / 100,
                y + (size * 47) / 100,
            )
        };
        let x0 = x + pad;
        let x4 = x + size - pad;
        let w = x4 - x0;
        let sw = (size as f32 / if circle { 15.5 } else { 14.0 }).max(1.4);
        self.draw_line(x0, y_top, x0 + w / 4, y_bot, white, sw);
        self.draw_line(x0 + w / 4, y_bot, x0 + w / 2, y_mid, white, sw);
        self.draw_line(x0 + w / 2, y_mid, x0 + (w * 3) / 4, y_bot, white, sw);
        self.draw_line(x0 + (w * 3) / 4, y_bot, x4, y_top, white, sw);
    }

    pub unsafe fn draw_chevron_down(&self, cx: i32, cy: i32, sz: i32, color_rgb: u32) {
        let c = to_argb(color_rgb, 225);
        let h = (sz / 2).max(2);
        self.draw_line(cx - sz, cy - h / 2, cx, cy + h, c, 1.4);
        self.draw_line(cx, cy + h, cx + sz, cy - h / 2, c, 1.4);
    }

    pub unsafe fn draw_toggle_switch(
        &self,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        checked: bool,
        hovered: bool,
        disabled: bool,
        t: &ThemePalette,
    ) {
        let rad = h / 2;
        let (track_col, border_col, alpha) = if disabled {
            (t.card_bg, t.border, 95)
        } else if checked {
            (t.accent, lighten(t.accent, 0.30), if hovered { 235 } else { 205 })
        } else {
            (if hovered { t.hover_bg } else { t.input_bg }, t.border, if hovered { 215 } else { 185 })
        };
        self.fill_draw_round_rect(
            x,
            y,
            w,
            h,
            rad,
            to_argb(track_col, alpha),
            to_argb(border_col, if checked { 220 } else if hovered { 180 } else { 115 }),
            1.0,
        );
        let knob_r = (h / 2 - 3).max(4);
        let cx = if checked { x + w - knob_r - 3 } else { x + knob_r + 3 };
        let cy = y + h / 2;
        let knob_col = if disabled {
            t.muted
        } else if checked {
            0x00FF_FFFF
        } else if t.is_light {
            t.muted
        } else {
            t.text_soft
        };
        self.fill_circle(cx, cy, knob_r, to_argb(knob_col, if disabled { 160 } else { 245 }));
    }

    pub unsafe fn draw_icon(&self, kind: IconKind, cx: i32, cy: i32, sz: i32, color_rgb: u32) {
        let c = to_argb(color_rgb, 235);
        let r = sz / 2;
        let sw = (sz as f32 / 12.0).max(1.3);
        match kind {
            IconKind::Overview => {
                // 3 dashboard bars
                self.draw_round_rect(cx - r, cy - r, sz, sz, sz / 5, c, sw);
                self.draw_line(cx - r / 2, cy + r / 2, cx - r / 2, cy, c, sw);
                self.draw_line(cx, cy + r / 2, cx, cy - r / 2 + 1, c, sw);
                self.draw_line(cx + r / 2, cy + r / 2, cx + r / 2, cy + 1, c, sw);
            }
            IconKind::Shield => {
                let pts = [
                    GpPoint { x: cx, y: cy - r },
                    GpPoint { x: cx + r - 1, y: cy - r / 2 },
                    GpPoint { x: cx + r - 2, y: cy + r / 4 },
                    GpPoint { x: cx, y: cy + r },
                    GpPoint { x: cx - r + 2, y: cy + r / 4 },
                    GpPoint { x: cx - r + 1, y: cy - r / 2 },
                ];
                self.draw_polygon(&pts, c, sw);
                self.draw_line(cx - r / 3, cy, cx - 1, cy + r / 3, c, sw);
                self.draw_line(cx - 1, cy + r / 3, cx + r / 2 - 1, cy - r / 3, c, sw);
            }
            IconKind::Folder => {
                let top_y = cy - r + 2;
                let bot_y = cy + r - 1;
                let x0 = cx - r;
                let x1 = cx + r;
                self.draw_line(x0, top_y, cx - 2, top_y, c, sw);
                self.draw_line(cx - 2, top_y, cx + 1, top_y + 3, c, sw);
                self.draw_line(cx + 1, top_y + 3, x1, top_y + 3, c, sw);
                self.draw_line(x1, top_y + 3, x1, bot_y, c, sw);
                self.draw_line(x1, bot_y, x0, bot_y, c, sw);
                self.draw_line(x0, bot_y, x0, top_y, c, sw);
            }
            IconKind::Clock => {
                self.draw_circle(cx, cy, r, c, sw);
                self.draw_line(cx, cy, cx, cy - r / 2, c, sw);
                self.draw_line(cx, cy, cx + r / 2, cy + 1, c, sw);
            }
            IconKind::File => {
                let x0 = cx - (r * 3) / 4;
                let x1 = cx + (r * 3) / 4;
                let y0 = cy - r;
                let y1 = cy + r;
                let pts = [
                    GpPoint { x: x0, y: y0 },
                    GpPoint { x: x1 - 4, y: y0 },
                    GpPoint { x: x1, y: y0 + 4 },
                    GpPoint { x: x1, y: y1 },
                    GpPoint { x: x0, y: y1 },
                ];
                self.draw_polygon(&pts, c, sw);
                self.draw_line(x0 + 3, cy, x1 - 3, cy, c, sw);
                self.draw_line(x0 + 3, cy + 4, x1 - 3, cy + 4, c, sw);
            }
            IconKind::Apps => {
                let s = (sz - 4) / 2;
                self.draw_round_rect(cx - r, cy - r, s, s, 2, c, sw);
                self.draw_round_rect(cx + 1, cy - r, s, s, 2, c, sw);
                self.draw_round_rect(cx - r, cy + 1, s, s, 2, c, sw);
                self.draw_round_rect(cx + 1, cy + 1, s, s, 2, c, sw);
            }
            IconKind::Tools => {
                // Stylized sliders / wrench lines
                self.draw_line(cx - r, cy - r / 2, cx + r, cy - r / 2, c, sw);
                self.draw_line(cx - r, cy + r / 2, cx + r, cy + r / 2, c, sw);
                self.fill_circle(cx - r / 3, cy - r / 2, 2, c);
                self.fill_circle(cx + r / 3, cy + r / 2, 2, c);
            }
            IconKind::Logs => {
                self.draw_line(cx - r, cy - r / 2, cx + r, cy - r / 2, c, sw);
                self.draw_line(cx - r, cy, cx + r / 2, cy, c, sw);
                self.draw_line(cx - r, cy + r / 2, cx + r, cy + r / 2, c, sw);
            }
            IconKind::Palette => {
                self.draw_circle(cx, cy, r, c, sw);
                self.fill_circle(cx - r / 3, cy - r / 4, 2, c);
                self.fill_circle(cx + r / 4, cy - r / 3, 2, c);
                self.fill_circle(cx + r / 3, cy + r / 5, 2, c);
            }
            IconKind::About => {
                self.draw_circle(cx, cy, r, c, sw);
                self.fill_circle(cx, cy - r / 3, 1, c);
                self.draw_line(cx, cy - 1, cx, cy + r / 2, c, sw);
            }
            IconKind::Search => {
                let cr = (sz * 3) / 10;
                self.draw_circle(cx - 2, cy - 2, cr, c, sw);
                self.draw_line(cx + cr - 3, cy + cr - 3, cx + r, cy + r, c, sw);
            }
            IconKind::Check => {
                self.draw_line(cx - r + 2, cy, cx - 1, cy + r - 3, c, sw + 0.3);
                self.draw_line(cx - 1, cy + r - 3, cx + r - 1, cy - r + 3, c, sw + 0.3);
            }
        }
    }
}

impl Drop for GpCanvas {
    fn drop(&mut self) {
        if !self.g.is_null() {
            unsafe {
                GdipDeleteGraphics(self.g);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IconKind {
    Overview,
    Shield,
    Folder,
    Clock,
    File,
    Apps,
    Tools,
    Logs,
    Palette,
    About,
    Search,
    Check,
}

pub fn pick_color_dialog(hwnd: isize, initial: u32) -> Option<u32> {
    let mut custom = [0x00FF_FFFFu32; 16];
    let mut cc = CHOOSECOLORW {
        lStructSize: std::mem::size_of::<CHOOSECOLORW>() as u32,
        hwndOwner: hwnd,
        hInstance: 0,
        rgbResult: initial,
        lpCustColors: custom.as_mut_ptr(),
        Flags: CC_RGBINIT | CC_FULLOPEN,
        lCustData: 0,
        lpfnHook: ptr::null(),
        lpTemplateName: ptr::null(),
    };
    let ok = unsafe { ChooseColorW(&mut cc) };
    if ok != 0 {
        Some(cc.rgbResult)
    } else {
        None
    }
}
