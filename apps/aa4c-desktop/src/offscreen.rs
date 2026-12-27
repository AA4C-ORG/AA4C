//! 零 GPU / 零窗口纯 Rust 离屏软件光栅化与 PNG 导出器（book/src/surfaces/desktop.md）。
//!
//! 用于在不弹窗、不抢焦点、无 Display Server 的环境下将 `DesktopApp` 四个主页面渲染为真实 PNG 截图，
//! 供视觉走查与三平台 CI 自动化验证。

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use egui::epaint::{ClippedPrimitive, ImageData, Primitive, TextureId};
use egui::{Color32, Context, Pos2, RawInput, Rect, TexturesDelta, Vec2};

use crate::model::NavPage;
use crate::ui::DesktopApp;

#[derive(Debug, Clone)]
struct CpuTexture {
    width: usize,
    height: usize,
    pixels: Vec<[u8; 4]>,
}

impl CpuTexture {
    fn from_image_data(data: &ImageData) -> Self {
        match data {
            ImageData::Color(img) => {
                let pixels = img
                    .pixels
                    .iter()
                    .map(|c| [c.r(), c.g(), c.b(), c.a()])
                    .collect();
                Self {
                    width: img.size[0],
                    height: img.size[1],
                    pixels,
                }
            }
        }
    }

    fn apply_patch(&mut self, pos: [usize; 2], patch: &ImageData) {
        let src = Self::from_image_data(patch);
        let [px, py] = pos;
        for y in 0..src.height {
            let dst_y = py.saturating_add(y);
            if dst_y >= self.height {
                break;
            }
            for x in 0..src.width {
                let dst_x = px.saturating_add(x);
                if dst_x >= self.width {
                    break;
                }
                if let (Some(&rgba), Some(slot)) = (
                    src.pixels.get(y * src.width + x),
                    self.pixels.get_mut(dst_y * self.width + dst_x),
                ) {
                    *slot = rgba;
                }
            }
        }
    }

    fn sample_bilinear(&self, u: f32, v: f32) -> [f32; 4] {
        if self.width == 0 || self.height == 0 {
            return [1.0, 1.0, 1.0, 1.0];
        }
        let fx = (u.clamp(0.0, 1.0) * (self.width.saturating_sub(1) as f32)).max(0.0);
        let fy = (v.clamp(0.0, 1.0) * (self.height.saturating_sub(1) as f32)).max(0.0);
        let x0 = (fx.floor() as usize).min(self.width.saturating_sub(1));
        let y0 = (fy.floor() as usize).min(self.height.saturating_sub(1));
        let x1 = (x0 + 1).min(self.width.saturating_sub(1));
        let y1 = (y0 + 1).min(self.height.saturating_sub(1));
        let tx = fx - (x0 as f32);
        let ty = fy - (y0 as f32);

        let c00 = self.get_f32(x0, y0);
        let c10 = self.get_f32(x1, y0);
        let c01 = self.get_f32(x0, y1);
        let c11 = self.get_f32(x1, y1);

        let mut out = [0.0f32; 4];
        for ((((slot, &v00), &v10), &v01), &v11) in out
            .iter_mut()
            .zip(c00.iter())
            .zip(c10.iter())
            .zip(c01.iter())
            .zip(c11.iter())
        {
            let top = v00 * (1.0 - tx) + v10 * tx;
            let bot = v01 * (1.0 - tx) + v11 * tx;
            *slot = top * (1.0 - ty) + bot * ty;
        }
        out
    }

    fn get_f32(&self, x: usize, y: usize) -> [f32; 4] {
        let p = self
            .pixels
            .get(y * self.width + x)
            .copied()
            .unwrap_or([255, 255, 255, 255]);
        [
            f32::from(p[0]) / 255.0,
            f32::from(p[1]) / 255.0,
            f32::from(p[2]) / 255.0,
            f32::from(p[3]) / 255.0,
        ]
    }
}

/// 纯 CPU 无头离屏截图渲染器（不弹窗、不抢焦点）。
#[derive(Debug, Default)]
pub struct OffscreenRenderer {
    textures: HashMap<TextureId, CpuTexture>,
}

impl OffscreenRenderer {
    pub fn new() -> Self {
        Self::default()
    }

    /// 渲染 `app` 指定页面为 RGBA8 像素并编码成 PNG 字节。
    pub fn render_page_png(
        &mut self,
        ctx: &Context,
        app: &mut DesktopApp,
        page: NavPage,
        width_pts: f32,
        height_pts: f32,
        pixels_per_point: f32,
    ) -> Result<Vec<u8>, String> {
        app.controller.vm.active_page = page;
        app.controller.refresh_all();

        // 运行两帧：第一帧计算字体图集与自适应布局，第二帧获得完整稳态绘制结果。
        let mut full_output = None;
        for step in 0..2 {
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(
                    Pos2::ZERO,
                    Vec2::new(width_pts, height_pts),
                )),
                time: Some(f64::from(step) * 0.1),
                ..RawInput::default()
            };
            ctx.set_pixels_per_point(pixels_per_point);
            let out = ctx.run(input, |c| app.render(c));
            self.apply_textures_delta(&out.textures_delta);
            full_output = Some(out);
        }

        let Some(out) = full_output else {
            return Err("no frame produced".to_string());
        };
        let primitives = ctx.tessellate(out.shapes, pixels_per_point);

        let w = (width_pts * pixels_per_point).round().max(1.0) as usize;
        let h = (height_pts * pixels_per_point).round().max(1.0) as usize;
        let mut fb = vec![[245u8, 247u8, 250u8, 255u8]; w * h];

        self.rasterize_primitives(&primitives, pixels_per_point, w, h, &mut fb);
        encode_rgba_png(w as u32, h as u32, &fb)
    }

    /// 将四个主页面全部离屏渲染为 PNG 写入 `out_dir`。
    pub fn dump_all_pages(
        &mut self,
        ctx: &Context,
        app: &mut DesktopApp,
        out_dir: &Path,
        width_pts: f32,
        height_pts: f32,
        pixels_per_point: f32,
    ) -> Result<Vec<std::path::PathBuf>, String> {
        fs::create_dir_all(out_dir).map_err(|e| format!("create screenshot dir: {e}"))?;
        let mut paths = Vec::new();
        for (page, filename) in [
            (NavPage::Home, "home.png"),
            (NavPage::Inbox, "inbox.png"),
            (NavPage::Spaces, "spaces.png"),
            (NavPage::Settings, "settings.png"),
        ] {
            let png =
                self.render_page_png(ctx, app, page, width_pts, height_pts, pixels_per_point)?;
            let target = out_dir.join(filename);
            fs::write(&target, &png).map_err(|e| format!("write {}: {e}", target.display()))?;
            paths.push(target);
        }
        Ok(paths)
    }

    fn apply_textures_delta(&mut self, delta: &TexturesDelta) {
        for (id, image_delta) in &delta.set {
            if let Some(pos) = image_delta.pos {
                if let Some(existing) = self.textures.get_mut(id) {
                    existing.apply_patch(pos, &image_delta.image);
                }
            } else {
                self.textures
                    .insert(*id, CpuTexture::from_image_data(&image_delta.image));
            }
        }
        for id in &delta.free {
            self.textures.remove(id);
        }
    }

    fn rasterize_primitives(
        &self,
        primitives: &[ClippedPrimitive],
        ppp: f32,
        fb_w: usize,
        fb_h: usize,
        fb: &mut [[u8; 4]],
    ) {
        for ClippedPrimitive {
            clip_rect,
            primitive,
        } in primitives
        {
            let Primitive::Mesh(mesh) = primitive else {
                continue;
            };
            let tex = self.textures.get(&mesh.texture_id);
            let clip_min_x = (clip_rect.min.x * ppp).floor().max(0.0) as usize;
            let clip_min_y = (clip_rect.min.y * ppp).floor().max(0.0) as usize;
            let clip_max_x = (clip_rect.max.x * ppp).ceil().max(0.0).min(fb_w as f32) as usize;
            let clip_max_y = (clip_rect.max.y * ppp).ceil().max(0.0).min(fb_h as f32) as usize;
            if clip_min_x >= clip_max_x || clip_min_y >= clip_max_y {
                continue;
            }

            let mut idx = 0;
            while idx + 2 < mesh.indices.len() {
                let (Some(&i0), Some(&i1), Some(&i2)) = (
                    mesh.indices.get(idx),
                    mesh.indices.get(idx + 1),
                    mesh.indices.get(idx + 2),
                ) else {
                    break;
                };
                idx += 3;
                let (Some(v0), Some(v1), Some(v2)) = (
                    mesh.vertices.get(i0 as usize),
                    mesh.vertices.get(i1 as usize),
                    mesh.vertices.get(i2 as usize),
                ) else {
                    continue;
                };

                let p0 = [v0.pos.x * ppp, v0.pos.y * ppp];
                let p1 = [v1.pos.x * ppp, v1.pos.y * ppp];
                let p2 = [v2.pos.x * ppp, v2.pos.y * ppp];

                let min_x = p0[0].min(p1[0]).min(p2[0]).floor().max(clip_min_x as f32) as usize;
                let max_x = p0[0].max(p1[0]).max(p2[0]).ceil().min(clip_max_x as f32) as usize;
                let min_y = p0[1].min(p1[1]).min(p2[1]).floor().max(clip_min_y as f32) as usize;
                let max_y = p0[1].max(p1[1]).max(p2[1]).ceil().min(clip_max_y as f32) as usize;

                if min_x >= max_x || min_y >= max_y {
                    continue;
                }

                let area = edge_fn(p0, p1, p2);
                if area.abs() < 1e-6 {
                    continue;
                }
                let inv_area = 1.0 / area;

                let c0 = color_to_f32(v0.color);
                let c1 = color_to_f32(v1.color);
                let c2 = color_to_f32(v2.color);

                for y in min_y..max_y {
                    let py = y as f32 + 0.5;
                    for x in min_x..max_x {
                        let px = x as f32 + 0.5;
                        let pt = [px, py];
                        let w0 = edge_fn(p1, p2, pt) * inv_area;
                        let w1 = edge_fn(p2, p0, pt) * inv_area;
                        let w2 = edge_fn(p0, p1, pt) * inv_area;
                        if w0 < -1e-4 || w1 < -1e-4 || w2 < -1e-4 {
                            continue;
                        }

                        // egui 顶点色与图集颜色均为 premultiplied sRGBA。
                        let mut src = [
                            w0 * c0[0] + w1 * c1[0] + w2 * c2[0],
                            w0 * c0[1] + w1 * c1[1] + w2 * c2[1],
                            w0 * c0[2] + w1 * c1[2] + w2 * c2[2],
                            w0 * c0[3] + w1 * c1[3] + w2 * c2[3],
                        ];
                        if let Some(t) = tex {
                            let u = w0 * v0.uv.x + w1 * v1.uv.x + w2 * v2.uv.x;
                            let v = w0 * v0.uv.y + w1 * v1.uv.y + w2 * v2.uv.y;
                            let tc = t.sample_bilinear(u, v);
                            for (s, &m) in src.iter_mut().zip(tc.iter()) {
                                *s *= m;
                            }
                        }

                        if src[3] <= 1e-4 {
                            continue;
                        }
                        if let Some(dst) = fb.get_mut(y * fb_w + x) {
                            let inv_a = 1.0 - src[3].clamp(0.0, 1.0);
                            let dr = f32::from(dst[0]) / 255.0;
                            let dg = f32::from(dst[1]) / 255.0;
                            let db = f32::from(dst[2]) / 255.0;
                            dst[0] = ((src[0] + dr * inv_a).clamp(0.0, 1.0) * 255.0).round() as u8;
                            dst[1] = ((src[1] + dg * inv_a).clamp(0.0, 1.0) * 255.0).round() as u8;
                            dst[2] = ((src[2] + db * inv_a).clamp(0.0, 1.0) * 255.0).round() as u8;
                            dst[3] = 255;
                        }
                    }
                }
            }
        }
    }
}

fn edge_fn(a: [f32; 2], b: [f32; 2], c: [f32; 2]) -> f32 {
    (c[0] - a[0]) * (b[1] - a[1]) - (c[1] - a[1]) * (b[0] - a[0])
}

fn color_to_f32(c: Color32) -> [f32; 4] {
    [
        f32::from(c.r()) / 255.0,
        f32::from(c.g()) / 255.0,
        f32::from(c.b()) / 255.0,
        f32::from(c.a()) / 255.0,
    ]
}

/// 零依赖纯 Rust 标准 PNG 编码器（RGBA8 + zlib stored blocks + CRC32 + Adler32）。
fn encode_rgba_png(width: u32, height: u32, pixels: &[[u8; 4]]) -> Result<Vec<u8>, String> {
    let w = width as usize;
    let h = height as usize;
    if pixels.len() != w.saturating_mul(h) {
        return Err("pixel buffer size mismatch".to_string());
    }

    // 每行加 1 字节过滤类型 0（None）。
    let mut raw = Vec::with_capacity(h * (1 + w * 4));
    for y in 0..h {
        raw.push(0u8);
        for x in 0..w {
            let p = pixels.get(y * w + x).copied().unwrap_or([0, 0, 0, 255]);
            raw.extend_from_slice(&p);
        }
    }

    let zlib = zlib_stored(&raw);
    let mut out = Vec::with_capacity(64 + zlib.len());
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(6); // color type RGBA
    ihdr.push(0); // compression
    ihdr.push(0); // filter
    ihdr.push(0); // interlace
    write_png_chunk(&mut out, *b"IHDR", &ihdr);
    write_png_chunk(&mut out, *b"IDAT", &zlib);
    write_png_chunk(&mut out, *b"IEND", &[]);
    Ok(out)
}

fn zlib_stored(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + (data.len() / 65535 + 1) * 5 + 6);
    out.push(0x78);
    out.push(0x01);

    let mut offset = 0usize;
    let total = data.len();
    loop {
        let remaining = total.saturating_sub(offset);
        let chunk_len = remaining.min(65535);
        let is_final = offset + chunk_len >= total;
        out.push(if is_final { 0x01 } else { 0x00 });
        let len_u16 = chunk_len as u16;
        out.extend_from_slice(&len_u16.to_le_bytes());
        out.extend_from_slice(&(!len_u16).to_le_bytes());
        if let Some(slice) = data.get(offset..offset + chunk_len) {
            out.extend_from_slice(slice);
        }
        offset += chunk_len;
        if is_final {
            break;
        }
    }

    let adler = adler32(data);
    out.extend_from_slice(&adler.to_be_bytes());
    out
}

fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + u32::from(byte)) % MOD_ADLER;
        b = (b + a) % MOD_ADLER;
    }
    (b << 16) | a
}

fn write_png_chunk(out: &mut Vec<u8>, kind: [u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(&kind);
    out.extend_from_slice(data);
    let mut crc = crc32_update(0xFFFF_FFFF, &kind);
    crc = crc32_update(crc, data);
    out.extend_from_slice(&(!crc).to_be_bytes());
}

fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    crc
}
