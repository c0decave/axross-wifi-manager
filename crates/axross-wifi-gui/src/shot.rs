//! Screenshots without a GPU (the README's pictures, docs/screenshots/):
//! egui's tessellated triangles drawn by a small software rasterizer
//! (premultiplied alpha, bilinear texture sampling), written as PNG. Only in
//! the tests: `AXW_SCREENSHOTS=DIR cargo test -p axross-wifi-gui
//! screenshots -- --ignored` renders the demo mode's tabs into DIR;
//! `AXW_SCREENSHOTS_CHECK=DIR` compares them with DIR's (CI). A relative DIR
//! is the workspace's.

use std::collections::HashMap;

use egui::epaint::{ClippedPrimitive, ImageData, Primitive, TextureId, Vertex};
use egui::{Color32, Rect};

/// A texture as egui handed it over.
struct Tex {
    w: usize,
    h: usize,
    px: Vec<Color32>,
}

pub struct Canvas {
    pub w: usize,
    pub h: usize,
    pub px: Vec<[f32; 4]>,
    textures: HashMap<TextureId, Tex>,
}

impl Canvas {
    pub fn new(w: usize, h: usize) -> Canvas {
        Canvas { w, h, px: vec![[0.0, 0.0, 0.0, 1.0]; w * h], textures: HashMap::new() }
    }

    pub fn apply_textures(&mut self, d: &egui::TexturesDelta) {
        for (id, deltas) in &d.set {
            for delta in deltas.iter() {
                let ImageData::Color(img) = &delta.image;
                let [iw, ih] = img.size;
                match delta.pos {
                    None => {
                        self.textures.insert(*id, Tex { w: iw, h: ih, px: img.pixels.clone() });
                    }
                    Some([x0, y0]) => {
                        if let Some(t) = self.textures.get_mut(id) {
                            for y in 0..ih {
                                for x in 0..iw {
                                    if x0 + x < t.w && y0 + y < t.h {
                                        t.px[(y0 + y) * t.w + x0 + x] = img.pixels[y * iw + x];
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        for id in &d.free {
            self.textures.remove(id);
        }
    }

    fn sample(&self, id: TextureId, u: f32, v: f32) -> [f32; 4] {
        let Some(t) = self.textures.get(&id) else { return [1.0; 4] };
        let x = (u * t.w as f32 - 0.5).clamp(0.0, (t.w - 1) as f32);
        let y = (v * t.h as f32 - 0.5).clamp(0.0, (t.h - 1) as f32);
        let (x0, y0) = (x.floor() as usize, y.floor() as usize);
        let (x1, y1) = ((x0 + 1).min(t.w - 1), (y0 + 1).min(t.h - 1));
        let (fx, fy) = (x - x0 as f32, y - y0 as f32);
        let c = |xx: usize, yy: usize| {
            let p = t.px[yy * t.w + xx];
            [p.r() as f32 / 255.0, p.g() as f32 / 255.0, p.b() as f32 / 255.0, p.a() as f32 / 255.0]
        };
        let (a, b, cc, d) = (c(x0, y0), c(x1, y0), c(x0, y1), c(x1, y1));
        let mut out = [0.0; 4];
        for i in 0..4 {
            let top = a[i] * (1.0 - fx) + b[i] * fx;
            let bot = cc[i] * (1.0 - fx) + d[i] * fx;
            out[i] = top * (1.0 - fy) + bot * fy;
        }
        out
    }

    fn triangle(&mut self, v: [&Vertex; 3], tex: TextureId, clip: Rect, ppp: f32) {
        let p: Vec<(f32, f32)> = v.iter().map(|x| (x.pos.x * ppp, x.pos.y * ppp)).collect();
        let area = (p[1].0 - p[0].0) * (p[2].1 - p[0].1) - (p[2].0 - p[0].0) * (p[1].1 - p[0].1);
        if area.abs() < 1e-6 {
            return;
        }
        let minx = p.iter().map(|q| q.0).fold(f32::MAX, f32::min).max(clip.min.x * ppp).max(0.0).floor() as i64;
        let maxx =
            p.iter().map(|q| q.0).fold(f32::MIN, f32::max).min(clip.max.x * ppp).min(self.w as f32).ceil() as i64;
        let miny = p.iter().map(|q| q.1).fold(f32::MAX, f32::min).max(clip.min.y * ppp).max(0.0).floor() as i64;
        let maxy =
            p.iter().map(|q| q.1).fold(f32::MIN, f32::max).min(clip.max.y * ppp).min(self.h as f32).ceil() as i64;
        let col: Vec<[f32; 4]> = v
            .iter()
            .map(|x| {
                [
                    x.color.r() as f32 / 255.0,
                    x.color.g() as f32 / 255.0,
                    x.color.b() as f32 / 255.0,
                    x.color.a() as f32 / 255.0,
                ]
            })
            .collect();
        for y in miny..maxy {
            for x in minx..maxx {
                let (px, py) = (x as f32 + 0.5, y as f32 + 0.5);
                let w0 = ((p[1].0 - px) * (p[2].1 - py) - (p[2].0 - px) * (p[1].1 - py)) / area;
                let w1 = ((p[2].0 - px) * (p[0].1 - py) - (p[0].0 - px) * (p[2].1 - py)) / area;
                let w2 = 1.0 - w0 - w1;
                if w0 < -1e-4 || w1 < -1e-4 || w2 < -1e-4 {
                    continue;
                }
                let u = w0 * v[0].uv.x + w1 * v[1].uv.x + w2 * v[2].uv.x;
                let vv = w0 * v[0].uv.y + w1 * v[1].uv.y + w2 * v[2].uv.y;
                let t = self.sample(tex, u, vv);
                let mut src = [0.0f32; 4];
                for i in 0..4 {
                    src[i] = (w0 * col[0][i] + w1 * col[1][i] + w2 * col[2][i]) * t[i];
                }
                let d = &mut self.px[y as usize * self.w + x as usize];
                // premultiplied "over"
                for i in 0..4 {
                    d[i] = src[i] + d[i] * (1.0 - src[3]);
                }
            }
        }
    }

    pub fn draw(&mut self, prims: &[ClippedPrimitive], ppp: f32) {
        for cp in prims {
            if let Primitive::Mesh(m) = &cp.primitive {
                for t in m.indices.as_chunks::<3>().0 {
                    let v = [&m.vertices[t[0] as usize], &m.vertices[t[1] as usize], &m.vertices[t[2] as usize]];
                    self.triangle(v, m.texture_id, cp.clip_rect, ppp);
                }
            }
        }
    }

    /// The pixels as 8-bit RGB.
    pub fn rgb(&self) -> Vec<u8> {
        self.px.iter().flat_map(|p| [p[0], p[1], p[2]].map(|c| (c.clamp(0.0, 1.0) * 255.0 + 0.5) as u8)).collect()
    }

    pub fn png(&self, path: &std::path::Path) -> Result<(), String> {
        let f = std::fs::File::create(path).map_err(|e| e.to_string())?;
        let mut enc = png::Encoder::new(std::io::BufWriter::new(f), self.w as u32, self.h as u32);
        enc.set_color(png::ColorType::Rgb);
        enc.set_depth(png::BitDepth::Eight);
        let mut w = enc.write_header().map_err(|e| e.to_string())?;
        w.write_image_data(&self.rgb()).map_err(|e| e.to_string())
    }

    /// How far a committed PNG is from this picture: the share of pixels
    /// that differ by more than a little in any channel (1.0 when the sizes
    /// differ or the file is not an 8-bit RGB PNG).
    pub fn differs_from(&self, path: &std::path::Path) -> Result<f64, String> {
        let f = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut r = png::Decoder::new(std::io::BufReader::new(f)).read_info().map_err(|e| e.to_string())?;
        let mut buf = vec![0; r.output_buffer_size().ok_or("too large")?];
        let info = r.next_frame(&mut buf).map_err(|e| e.to_string())?;
        if info.width as usize != self.w
            || info.height as usize != self.h
            || info.color_type != png::ColorType::Rgb
            || info.bit_depth != png::BitDepth::Eight
        {
            return Ok(1.0);
        }
        let ours = self.rgb();
        let off = ours
            .as_chunks::<3>()
            .0
            .iter()
            .zip(buf[..info.buffer_size()].as_chunks::<3>().0)
            .filter(|(a, b)| a.iter().zip(b.iter()).any(|(x, y)| x.abs_diff(*y) > 8))
            .count();
        Ok(off as f64 / (self.w * self.h) as f64)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::app::{App, Tab};
    use crate::worker::{Source, start};

    #[test]
    fn rasterizer_fills_a_triangle() {
        let mut c = Canvas::new(10, 10);
        let mut m = egui::Mesh::default();
        m.colored_vertex(egui::pos2(0.0, 0.0), Color32::RED);
        m.colored_vertex(egui::pos2(10.0, 0.0), Color32::RED);
        m.colored_vertex(egui::pos2(0.0, 10.0), Color32::RED);
        m.add_triangle(0, 1, 2);
        let cp = ClippedPrimitive {
            clip_rect: Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(10.0, 10.0)),
            primitive: Primitive::Mesh(m),
        };
        // the default texture is white: without a texture, sampling gives 1
        c.draw(&[cp], 1.0);
        assert_eq!(c.px[0], [1.0, 0.0, 0.0, 1.0]);
        assert_eq!(c.px[99], [0.0, 0.0, 0.0, 1.0], "the other half stays");
    }

    /// The README's pictures: the demo window, every tab. With
    /// AXW_SCREENSHOTS=DIR they are written to DIR; with
    /// AXW_SCREENSHOTS_CHECK=DIR they are compared with the PNGs in DIR (CI:
    /// the committed ones must be current).
    #[test]
    #[ignore = "writes PNGs: AXW_SCREENSHOTS=DIR cargo test -p axross-wifi-gui screenshots -- --ignored"]
    fn screenshots() {
        // a relative path is the workspace's (cargo test runs in the crate's
        // own folder)
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let path = |v: std::ffi::OsString| {
            let p = std::path::PathBuf::from(v);
            if p.is_absolute() { p } else { root.join(p) }
        };
        let write = std::env::var_os("AXW_SCREENSHOTS").map(path);
        let check = std::env::var_os("AXW_SCREENSHOTS_CHECK").map(path);
        if write.is_none() && check.is_none() {
            return;
        }
        if let Some(dir) = &write {
            std::fs::create_dir_all(dir).unwrap();
        }
        let mut stale = Vec::new();
        let ctx = egui::Context::default();
        let ppp = 1.25;
        ctx.set_pixels_per_point(ppp);
        let tmp = std::env::temp_dir().join(format!("axw-shot-{}", std::process::id()));
        let w = start(ctx.clone(), Source::Demo, axross_wifi_client::store::Store::at(&tmp));
        let mut app = App::new(&ctx, w, true);
        app.load_demo();
        let (sw, sh) = (1280.0f32, 800.0f32);
        let screen = Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(sw, sh));
        let mut canvas = Canvas::new((sw * ppp) as usize, (sh * ppp) as usize);
        let frame = |app: &mut App, canvas: &mut Canvas, keep: bool| {
            let input = egui::RawInput { screen_rect: Some(screen), ..Default::default() };
            let out = ctx.run_ui(input, |ui| app.draw(ui));
            let egui::FullOutput { mut textures_delta, shapes, .. } = out;
            canvas.apply_textures(&textures_delta);
            textures_delta.clear();
            if keep {
                let prims = ctx.tessellate(shapes, ppp);
                canvas.px.iter_mut().for_each(|p| *p = [0.0, 0.0, 0.0, 1.0]);
                canvas.draw(&prims, ppp);
            }
        };
        for _ in 0..50 {
            frame(&mut app, &mut canvas, false);
            std::thread::sleep(Duration::from_millis(10));
        }
        // English keeps the names the README already links; the other languages add `-de`, `-pl`, `-es`
        for lang in axross_wifi_core::i18n::Lang::ALL {
            let _lang = crate::testlang::in_lang(lang);
            let suffix =
                if lang == axross_wifi_core::i18n::Lang::En { String::new() } else { format!("-{}", lang.code()) };
            app.refresh_texts();
            for _ in 0..4 {
                frame(&mut app, &mut canvas, false);
            }
            for (tab, name) in [
                (Tab::Canvas, "canvas"),
                (Tab::Networks, "networks"),
                (Tab::Firewall, "firewall"),
                (Tab::Radios, "radios"),
            ] {
                app.tab = tab;
                app.select_network("guest");
                for _ in 0..4 {
                    frame(&mut app, &mut canvas, false);
                }
                frame(&mut app, &mut canvas, true);
                let file = format!("{name}{suffix}.png");
                if let Some(dir) = &write {
                    canvas.png(&dir.join(&file)).unwrap();
                }
                if let Some(dir) = &check {
                    let off = canvas.differs_from(&dir.join(&file)).unwrap();
                    // (fonts and layout are egui's own: only rounding may differ)
                    if off > 0.002 {
                        stale.push(format!("{file} ({:.2} % of the pixels)", off * 100.0));
                    }
                }
            }
        }
        let _ = std::fs::remove_dir_all(&tmp);
        assert!(
            stale.is_empty(),
            "screenshots not current, render them again (AXW_SCREENSHOTS=docs/screenshots): {stale:?}"
        );
    }
}
