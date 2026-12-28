//! Génération pure-Rust du logo « Precision Apex Core » de DFWOptimizer.
//!
//! Fournit :
//! - un rendu vectoriel 4x4 MSAA en pixels BGRA **bottom-up** pour les icônes Win32 / tray ;
//! - l'encodage DIB 32 bits (`biHeight = size * 2`) et `.ico` multi-résolutions.

/// Sommets normalisés [0..256] de l'armature hexagonale ouverte (portail à -30°).
pub const FRAME_POLY: [(f32, f32); 14] = [
    (181.5, 68.2),
    (172.0, 51.8),
    (84.0, 51.8),
    (40.0, 128.0),
    (84.0, 204.2),
    (172.0, 204.2),
    (216.0, 128.0),
    (206.5, 111.5),
    (178.0, 128.0),
    (153.0, 171.3),
    (103.0, 171.3),
    (78.0, 128.0),
    (103.0, 84.7),
    (153.0, 84.7),
];

/// Sommets normalisés [0..256] du cœur cinétique blanc (flèche à -30°).
pub const CORE_POLY: [(f32, f32); 4] = [
    (207.7, 82.0),
    (102.2, 123.3),
    (122.8, 131.0),
    (119.2, 152.7),
];

/// Palette du noyau (légèrement épaissi aux petites tailles <= 24 px).
const CORE_POLY_SMALL: [(f32, f32); 4] = [
    (211.0, 80.0),
    (96.0, 121.0),
    (120.5, 131.0),
    (116.5, 158.0),
];

#[inline]
fn lerp_rgb(a: [f32; 3], b: [f32; 3], t: f32) -> [f32; 3] {
    let t = t.clamp(0.0, 1.0);
    [
        a[0] + (b[0] - a[0]) * t,
        a[1] + (b[1] - a[1]) * t,
        a[2] + (b[2] - a[2]) * t,
    ]
}

#[inline]
fn point_in_poly(x: f32, y: f32, poly: &[(f32, f32)]) -> bool {
    let mut inside = false;
    let n = poly.len();
    let mut j = n - 1;
    for i in 0..n {
        let (xi, yi) = poly[i];
        let (xj, yj) = poly[j];
        let intersects = ((yi > y) != (yj > y))
            && (x < (xj - xi) * (y - yi) / (yj - yi) + xi);
        if intersects {
            inside = !inside;
        }
        j = i;
    }
    inside
}

const RIM_SMALL_S4: f32 = 0.90 * 0.90 * 0.90 * 0.90 * 0.90; // conservative lower bound for 0.90^4.2 (~0.642)
const RIM_NORMAL_S4: f32 = 0.945 * 0.945 * 0.945 * 0.945 * 0.945; // conservative lower bound for 0.945^4.2 (~0.788)

/// Superellipse (squircle) normalisée centrée en (128, 128), demi-côté 116, exposant 4.2.
#[cfg(test)]
#[inline]
fn squircle_norm(x: f32, y: f32) -> f32 {
    let ax = (x - 128.0).abs() / 116.0;
    let ay = (y - 128.0).abs() / 116.0;
    if ax > 1.0 || ay > 1.0 {
        return ax.max(ay);
    }
    let s4 = ax.powf(4.2) + ay.powf(4.2);
    s4.powf(1.0 / 4.2)
}

#[inline]
fn sample_logo_rgba(vx: f32, vy: f32, active: bool, small_cut: bool) -> [f32; 4] {
    let ax = (vx - 128.0).abs() / 116.0;
    let ay = (vy - 128.0).abs() / 116.0;
    if ax > 1.0 || ay > 1.0 {
        return [0.0, 0.0, 0.0, 0.0];
    }
    let s4 = ax.powf(4.2) + ay.powf(4.2);
    if s4 > 1.0 {
        return [0.0, 0.0, 0.0, 0.0];
    }

    let (frame_lo, frame_mid, frame_hi, rim_rgb, rim_alpha) = if active {
        (
            [22.0, 163.0, 74.0],  // #16A34A
            [34.0, 197.0, 94.0],  // #22C55E
            [74.0, 222.0, 128.0], // #4ADE80
            [74.0, 222.0, 128.0],
            if small_cut { 0.62 } else { 0.42 },
        )
    } else {
        (
            [37.0, 99.0, 235.0],  // #2563EB
            [14.0, 165.0, 233.0], // #0EA5E9
            [56.0, 189.0, 248.0], // #38BDF8
            [56.0, 189.0, 248.0],
            if small_cut { 0.56 } else { 0.36 },
        )
    };

    // Fond tuile obsidienne avec dégradé vertical subtil
    let bg_t = (vy - 12.0) / 232.0;
    let mut rgb = lerp_rgb([18.0, 24.0, 38.0], [7.0, 10.0, 18.0], bg_t);

    // Lueur radiale très discrète derrière le noyau
    let gx = vx - 134.0;
    let gy = vy - 122.0;
    let g2 = gx * gx + gy * gy;
    if g2 < 118.0 * 118.0 {
        let glow = 1.0 - g2.sqrt() / 118.0;
        let glow_strength = glow * glow * if active { 0.16 } else { 0.14 };
        rgb = lerp_rgb(rgb, frame_hi, glow_strength);
    }

    // Liseré interne lumineux pour détacher la tuile sur barre des tâches claire ET sombre
    // (évite le troisième powf sur l'intérieur de la tuile).
    let (rim_inner, rim_s4_min) = if small_cut {
        (0.90, RIM_SMALL_S4)
    } else {
        (0.945, RIM_NORMAL_S4)
    };
    if s4 >= rim_s4_min {
        let sq = s4.powf(1.0 / 4.2);
        if sq >= rim_inner && sq <= 0.992 {
            rgb = lerp_rgb(rgb, rim_rgb, rim_alpha);
        }
    }

    // Armature hexagonale ouverte (dégradé diagonal #2563EB -> #0EA5E9 -> #38BDF8 ou vert actif)
    if point_in_poly(vx, vy, &FRAME_POLY) {
        let gt = (((vx - 40.0) / 176.0) * 0.62 + ((204.2 - vy) / 152.4) * 0.38).clamp(0.0, 1.0);
        rgb = if gt < 0.55 {
            lerp_rgb(frame_lo, frame_mid, gt / 0.55)
        } else {
            lerp_rgb(frame_mid, frame_hi, (gt - 0.55) / 0.45)
        };
    }

    // Cœur cinétique blanc
    let core = if small_cut { &CORE_POLY_SMALL } else { &CORE_POLY };
    if point_in_poly(vx, vy, core) {
        let ct = (((vx - 102.0) / 106.0) * 0.65 + ((152.0 - vy) / 70.0) * 0.35).clamp(0.0, 1.0);
        rgb = lerp_rgb([226.0, 232.0, 240.0], [255.0, 255.0, 255.0], ct);
    }

    [rgb[0], rgb[1], rgb[2], 1.0]
}

/// Rendu anti-aliasé 4x4 MSAA du logo en pixels BGRA **bottom-up** (`size x size`).
pub fn render_logo_bgra(size: u32, active: bool) -> Vec<u8> {
    let s = size.max(1) as usize;
    let mut out = vec![0u8; s * s * 4];
    let small_cut = size <= 24;
    let samples = 4usize;
    let inv_samples = 1.0 / (samples * samples) as f32;
    let scale = 256.0 / s as f32;
    let row_bytes = s * 4;

    for y in 0..s {
        // Bottom-up : la ligne 0 du tampon est la ligne du bas
        let dst_y = s - 1 - y;
        let row = &mut out[dst_y * row_bytes..(dst_y + 1) * row_bytes];
        for x in 0..s {
            let mut sum_r = 0.0f32;
            let mut sum_g = 0.0f32;
            let mut sum_b = 0.0f32;
            let mut sum_a = 0.0f32;

            for sy in 0..samples {
                let py = (y as f32 + (sy as f32 + 0.5) / samples as f32) * scale;
                for sx in 0..samples {
                    let px = (x as f32 + (sx as f32 + 0.5) / samples as f32) * scale;
                    let c = sample_logo_rgba(px, py, active, small_cut);
                    if c[3] > 0.0 {
                        sum_r += c[0] * c[3];
                        sum_g += c[1] * c[3];
                        sum_b += c[2] * c[3];
                        sum_a += c[3];
                    }
                }
            }

            let alpha = (sum_a * inv_samples).clamp(0.0, 1.0);
            if alpha > 0.0 {
                let r = (sum_r / sum_a).round().clamp(0.0, 255.0) as u8;
                let g = (sum_g / sum_a).round().clamp(0.0, 255.0) as u8;
                let b = (sum_b / sum_a).round().clamp(0.0, 255.0) as u8;
                let a = (alpha * 255.0).round().clamp(0.0, 255.0) as u8;
                let i = x * 4;
                row[i] = b;
                row[i + 1] = g;
                row[i + 2] = r;
                row[i + 3] = a;
            }
        }
    }

    out
}

/// Convertit le rendu BGRA bottom-up en RGBA **top-down** (`[R, G, B, A]`) pour `iced::window::icon::from_rgba`.
pub fn render_logo_rgba_top_down(size: u32, active: bool) -> Vec<u8> {
    let s = size.max(1) as usize;
    let bgra = render_logo_bgra(s as u32, active);
    let mut rgba = vec![0u8; s * s * 4];
    for y in 0..s {
        let src_row = (s - 1 - y) * s * 4;
        let dst_row = y * s * 4;
        for x in 0..s {
            let si = src_row + x * 4;
            let di = dst_row + x * 4;
            rgba[di] = bgra[si + 2];
            rgba[di + 1] = bgra[si + 1];
            rgba[di + 2] = bgra[si];
            rgba[di + 3] = bgra[si + 3];
        }
    }
    rgba
}

/// Rendu RGBA top-down mis en cache via `OnceLock` (chemin rapide sans verrou pour 32×32 idle/actif).
pub fn render_logo_rgba_top_down_cached(size: u32, active: bool) -> &'static [u8] {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    static IDLE_32: OnceLock<Vec<u8>> = OnceLock::new();
    static ACTIVE_32: OnceLock<Vec<u8>> = OnceLock::new();
    static OTHER_CACHE: OnceLock<Mutex<HashMap<(u32, bool), &'static [u8]>>> = OnceLock::new();

    if size == 32 {
        return if active {
            ACTIVE_32
                .get_or_init(|| render_logo_rgba_top_down(32, true))
                .as_slice()
        } else {
            IDLE_32
                .get_or_init(|| render_logo_rgba_top_down(32, false))
                .as_slice()
        };
    }

    let map = OTHER_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap();
    guard.entry((size, active)).or_insert_with(|| {
        let boxed = render_logo_rgba_top_down(size, active).into_boxed_slice();
        Box::leak(boxed)
    })
}

/// Construit un bloc DIB 32 bits ICO/Win32 valide (`BITMAPINFOHEADER` + BGRA bottom-up + masque AND).
pub fn build_icon_dib_bytes(size: u32, active: bool) -> Vec<u8> {
    let s = size.max(1);
    let bgra = render_logo_bgra(s, active);
    let mask_stride = ((s + 31) / 32) * 4;
    let mask_len = (mask_stride * s) as usize;
    let mut dib = Vec::with_capacity(40 + bgra.len() + mask_len);

    // BITMAPINFOHEADER (40 octets)
    dib.extend_from_slice(&40u32.to_le_bytes()); // biSize
    dib.extend_from_slice(&(s as i32).to_le_bytes()); // biWidth
    dib.extend_from_slice(&((s * 2) as i32).to_le_bytes()); // biHeight (XOR + AND)
    dib.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
    dib.extend_from_slice(&32u16.to_le_bytes()); // biBitCount
    dib.extend_from_slice(&0u32.to_le_bytes()); // biCompression (BI_RGB)
    dib.extend_from_slice(&(bgra.len() as u32).to_le_bytes()); // biSizeImage
    dib.extend_from_slice(&0i32.to_le_bytes()); // biXPelsPerMeter
    dib.extend_from_slice(&0i32.to_le_bytes()); // biYPelsPerMeter
    dib.extend_from_slice(&0u32.to_le_bytes()); // biClrUsed
    dib.extend_from_slice(&0u32.to_le_bytes()); // biClrImportant

    // XOR bitmap (BGRA bottom-up)
    dib.extend_from_slice(&bgra);

    // Masque AND 1 bpp bottom-up (bit = 1 où alpha == 0)
    let mut mask = vec![0u8; mask_len];
    for dst_y in 0..s {
        for x in 0..s {
            let alpha = bgra[((dst_y * s + x) * 4 + 3) as usize];
            if alpha == 0 {
                let byte_idx = (dst_y * mask_stride + x / 8) as usize;
                let bit = 7 - (x % 8);
                mask[byte_idx] |= 1 << bit;
            }
        }
    }
    dib.extend_from_slice(&mask);
    dib
}

/// Construit un fichier `.ico` multi-résolutions complet.
pub fn build_ico_file(sizes: &[u32], active: bool) -> Vec<u8> {
    let entries: Vec<(u32, Vec<u8>)> = sizes
        .iter()
        .copied()
        .map(|sz| (sz, build_icon_dib_bytes(sz, active)))
        .collect();

    let header_len = 6 + entries.len() * 16;
    let total_len = header_len + entries.iter().map(|(_, d)| d.len()).sum::<usize>();
    let mut out = Vec::with_capacity(total_len);

    // ICONDIR
    out.extend_from_slice(&0u16.to_le_bytes()); // Reserved
    out.extend_from_slice(&1u16.to_le_bytes()); // Type = ICON
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());

    let mut offset = header_len as u32;
    for (sz, dib) in &entries {
        let dim = if *sz >= 256 { 0u8 } else { *sz as u8 };
        out.push(dim); // bWidth
        out.push(dim); // bHeight
        out.push(0); // bColorCount
        out.push(0); // bReserved
        out.extend_from_slice(&1u16.to_le_bytes()); // wPlanes
        out.extend_from_slice(&32u16.to_le_bytes()); // wBitCount
        out.extend_from_slice(&(dib.len() as u32).to_le_bytes()); // dwBytesInRes
        out.extend_from_slice(&offset.to_le_bytes()); // dwImageOffset
        offset += dib.len() as u32;
    }

    for (_, dib) in entries {
        out.extend_from_slice(&dib);
    }
    out
}

/// Crée un `HICON` Windows net à partir du DIB 32 bits généré en mémoire.
#[cfg(windows)]
pub fn create_hicon(
    size: i32,
    active: bool,
) -> windows_sys::Win32::UI::WindowsAndMessaging::HICON {
    use windows_sys::Win32::UI::WindowsAndMessaging::{CreateIconFromResourceEx, LR_DEFAULTCOLOR};

    let sz = size.max(16) as u32;
    let dib = build_icon_dib_bytes(sz, active);
    unsafe {
        CreateIconFromResourceEx(
            dib.as_ptr(),
            dib.len() as u32,
            1, // TRUE = icon
            0x0003_0000,
            sz as i32,
            sz as i32,
            LR_DEFAULTCOLOR,
        )
    }
}

#[cfg(test)]
pub(crate) fn encode_rgba_png(width: usize, height: usize, rgba: &[u8]) -> Vec<u8> {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }

    fn adler32(data: &[u8]) -> u32 {
        let (mut a, mut b) = (1u32, 0u32);
        for &byte in data {
            a = (a + u32::from(byte)) % 65521;
            b = (b + a) % 65521;
        }
        (b << 16) | a
    }

    fn push_chunk(out: &mut Vec<u8>, kind: &[u8; 4], payload: &[u8]) {
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        let start = out.len();
        out.extend_from_slice(kind);
        out.extend_from_slice(payload);
        let crc = crc32(&out[start..]);
        out.extend_from_slice(&crc.to_be_bytes());
    }

    let mut raw = Vec::with_capacity(height * (1 + width * 4));
    for y in 0..height {
        raw.push(0); // filtre None
        let row = y * width * 4;
        raw.extend_from_slice(&rgba[row..row + width * 4]);
    }

    let mut zlib = Vec::with_capacity(raw.len() + raw.len() / 65535 * 5 + 16);
    zlib.extend_from_slice(&[0x78, 0x01]); // zlib header (no compression)
    let chunks: Vec<&[u8]> = raw.chunks(65535).collect();
    for (idx, chunk) in chunks.iter().enumerate() {
        let last = idx + 1 == chunks.len();
        zlib.push(if last { 0x01 } else { 0x00 });
        let len = chunk.len() as u16;
        zlib.extend_from_slice(&len.to_le_bytes());
        zlib.extend_from_slice(&(!len).to_le_bytes());
        zlib.extend_from_slice(chunk);
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = Vec::with_capacity(zlib.len() + 64);
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&(width as u32).to_be_bytes());
    ihdr.extend_from_slice(&(height as u32).to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit RGBA
    push_chunk(&mut png, b"IHDR", &ihdr);
    push_chunk(&mut png, b"IDAT", &zlib);
    push_chunk(&mut png, b"IEND", &[]);
    png
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logo_dib_and_ico_format_are_valid() {
        let dib = build_icon_dib_bytes(32, false);
        assert_eq!(i32::from_le_bytes(dib[4..8].try_into().unwrap()), 32);
        assert_eq!(i32::from_le_bytes(dib[8..12].try_into().unwrap()), 64);
        assert_eq!(u16::from_le_bytes(dib[14..16].try_into().unwrap()), 32);
        assert_eq!(dib.len(), 40 + 4096 + 128);

        let bgra = &dib[40..40 + 4096];
        // Coins transparents (bottom-up : x=0,y=0 est un coin)
        assert_eq!(bgra[3], 0, "squircle corner must be transparent");

        // Corps de la tuile opaque et noyau blanc présent (~75% d'une grille 32x32)
        let opaque_count = bgra.chunks_exact(4).filter(|px| px[3] > 200).count();
        assert!(opaque_count > 650, "logo tile should fill squircle (got {opaque_count})");
        let bright_core = bgra
            .chunks_exact(4)
            .filter(|px| px[0] > 220 && px[1] > 220 && px[2] > 220 && px[3] > 220)
            .count();
        assert!(bright_core > 8, "white kinetic core must be visible at 32px (got {bright_core})");

        // L'état actif (vert) se distingue de l'état veille (cyan/bleu)
        let active_bgra = render_logo_bgra(32, true);
        let idle_blue: u32 = bgra.chunks_exact(4).map(|p| u32::from(p[0])).sum();
        let active_blue: u32 = active_bgra.chunks_exact(4).map(|p| u32::from(p[0])).sum();
        assert!(idle_blue > active_blue, "idle icon should have stronger blue channel");

        let ico = build_ico_file(&[16, 24, 32, 48, 64, 128, 256], false);
        assert_eq!(&ico[0..4], &[0, 0, 1, 0]);
        assert_eq!(u16::from_le_bytes(ico[4..6].try_into().unwrap()), 7);
    }

    #[test]
    fn cached_rgba_matches_uncached_and_reuses_buffer() {
        for active in [false, true] {
            let direct = render_logo_rgba_top_down(32, active);
            let cached_a = render_logo_rgba_top_down_cached(32, active);
            let cached_b = render_logo_rgba_top_down_cached(32, active);
            assert_eq!(cached_a, direct.as_slice());
            assert_eq!(cached_a.as_ptr(), cached_b.as_ptr());
        }
        assert_eq!(squircle_norm(128.0, 128.0), 0.0);
        assert!(squircle_norm(0.0, 0.0) > 1.0);
    }

    #[cfg(windows)]
    #[test]
    fn windows_hicon_creation_succeeds() {
        use windows_sys::Win32::UI::WindowsAndMessaging::DestroyIcon;
        for (sz, active) in [(16, false), (32, false), (48, true)] {
            let h = create_hicon(sz, active);
            assert!(!h.is_null(), "create_hicon({sz}, {active}) returned null");
            unsafe { DestroyIcon(h) };
        }
    }

    #[test]
    #[ignore = "Régénère assets/DFWOptimizer.ico et la planche visuelle du logo dans scratch/"]
    fn generate_logo_ico_and_preview_sheet() {
        let ico = build_ico_file(&[16, 24, 32, 48, 64, 128, 256], false);
        std::fs::write("assets/DFWOptimizer.ico", &ico).expect("write assets/DFWOptimizer.ico");

        // Planche comparative : veille (haut) & actif (bas) sur fond sombre (gauche) et clair (droite)
        let (w, h) = (960usize, 560usize);
        let mut rgba = vec![0u8; w * h * 4];
        for y in 0..h {
            let dark_half = y < h / 2;
            let c = if dark_half {
                [10u8, 14u8, 22u8, 255u8]
            } else {
                [241u8, 245u8, 249u8, 255u8]
            };
            for x in 0..w {
                let i = (y * w + x) * 4;
                rgba[i..i + 4].copy_from_slice(&c);
            }
        }

        let blit = |dst: &mut [u8], dx: usize, dy: usize, size: u32, active: bool| {
            let s = size as usize;
            let src = render_logo_bgra(size, active);
            for y in 0..s {
                let src_y = s - 1 - y;
                for x in 0..s {
                    let si = (src_y * s + x) * 4;
                    let a = src[si + 3] as f32 / 255.0;
                    if a <= 0.0 {
                        continue;
                    }
                    let di = ((dy + y) * w + (dx + x)) * 4;
                    let sr = src[si + 2] as f32;
                    let sg = src[si + 1] as f32;
                    let sb = src[si] as f32;
                    dst[di] = (sr * a + dst[di] as f32 * (1.0 - a)).round() as u8;
                    dst[di + 1] = (sg * a + dst[di + 1] as f32 * (1.0 - a)).round() as u8;
                    dst[di + 2] = (sb * a + dst[di + 2] as f32 * (1.0 - a)).round() as u8;
                    dst[di + 3] = 255;
                }
            }
        };

        for (band_idx, band_y) in [12usize, 292usize].into_iter().enumerate() {
            let active_mode = band_idx == 1;
            // Grande taille (256px)
            blit(&mut rgba, 24, band_y, 256, active_mode);
            // Taille moyenne / petite (64, 32, 24, 16)
            blit(&mut rgba, 312, band_y + 96, 64, active_mode);
            blit(&mut rgba, 404, band_y + 112, 32, active_mode);
            blit(&mut rgba, 464, band_y + 116, 24, active_mode);
            blit(&mut rgba, 514, band_y + 120, 16, active_mode);
            // Comparatif côte à côte de l'autre état (128px)
            blit(&mut rgba, 580, band_y + 64, 128, !active_mode);
            // Zoom 64px -> 16px (x4 pixel preview) à droite
            let small = render_logo_bgra(16, active_mode);
            for sy in 0..16usize {
                for sx in 0..16usize {
                    let si = ((15 - sy) * 16 + sx) * 4;
                    let a = small[si + 3] as f32 / 255.0;
                    if a <= 0.0 {
                        continue;
                    }
                    for zy in 0..8usize {
                        for zx in 0..8usize {
                            let di = ((band_y + 64 + sy * 8 + zy) * w + (756 + sx * 8 + zx)) * 4;
                            rgba[di] = (small[si + 2] as f32 * a + rgba[di] as f32 * (1.0 - a)).round() as u8;
                            rgba[di + 1] = (small[si + 1] as f32 * a + rgba[di + 1] as f32 * (1.0 - a)).round() as u8;
                            rgba[di + 2] = (small[si] as f32 * a + rgba[di + 2] as f32 * (1.0 - a)).round() as u8;
                            rgba[di + 3] = 255;
                        }
                    }
                }
            }
        }

        let out_dir = r"C:\Users\noah\.gemini\antigravity\brain\429c2797-72b4-42df-a422-2fab34e3c33d\scratch";
        std::fs::create_dir_all(out_dir).expect("create scratch dir");
        let out_path = format!(r"{out_dir}\logo_sheet.png");
        let png = encode_rgba_png(w, h, &rgba);
        std::fs::write(&out_path, &png).expect("write logo_sheet.png");
    }
}
