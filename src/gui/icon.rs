//! Génération pure-Rust d'icônes Win32 multi-résolutions (bouclier + éclair).
//!
//! Utilise `CreateIconFromResourceEx` avec un DIB 32 bits bottom-up (`biHeight = size * 2`)
//! et un masque AND 1 bpp conforme à la spécification Windows (corrige l'icône invisible
//! dans la zone de notification et la barre des tâches).

/// Rendu anti-aliasé d'un bouclier avec éclair en pixels BGRA **bottom-up** (`size x size`).
pub fn render_shield_bgra(size: u32, accent_rgb: (u8, u8, u8)) -> Vec<u8> {
    let s = size.max(1) as usize;
    let mut out = vec![0u8; s * s * 4];
    let (ar, ag, ab) = accent_rgb;
    let inv_s = 1.0 / s as f32;

    for y in 0..s {
        // y_norm en coordonnées top-down [0, 1]
        let ny = (y as f32 + 0.5) * inv_s;
        for x in 0..s {
            let nx = ((x as f32 + 0.5) * inv_s - 0.5).abs();

            // Forme de bouclier symétrique en coordonnées normalisées
            let half_w = if ny < 0.08 {
                -1.0
            } else if ny <= 0.48 {
                // Légère courbe en haut
                let top_t = ((ny - 0.08) / 0.10).clamp(0.0, 1.0);
                0.38 * (0.72 + 0.28 * top_t)
            } else if ny <= 0.92 {
                let t = (ny - 0.48) / 0.44;
                0.38 * (1.0 - t * t * 0.98)
            } else {
                -1.0
            };

            let edge_dist = half_w - nx;
            let top_dist = ny - 0.08;
            let bot_dist = 0.92 - ny;
            let signed_dist = edge_dist.min(top_dist).min(bot_dist);
            let aa = (signed_dist * s as f32 + 0.5).clamp(0.0, 1.0);

            if aa <= 0.0 {
                continue;
            }

            // Éclair blanc très lisible au centre
            let sx = (x as f32 + 0.5) * inv_s;
            let sy = ny;
            let bolt_top = sy >= 0.23 && sy <= 0.54 && {
                let t = (sy - 0.23) / 0.31;
                let cx = 0.54 - t * 0.11;
                (sx - cx).abs() <= 0.085
            };
            let bolt_bot = sy >= 0.46 && sy <= 0.77 && {
                let t = (sy - 0.46) / 0.31;
                let cx = 0.56 - t * 0.12;
                (sx - cx).abs() <= 0.075
            };
            let is_bolt = bolt_top || bolt_bot;

            // Bordure lumineuse pour contraster sur thème clair ET sombre
            let border_band = (signed_dist * s as f32) < (s as f32 * 0.085).max(1.2);
            let (r, g, b) = if is_bolt {
                (250u8, 252u8, 255u8)
            } else if border_band {
                (
                    ar.saturating_add(48),
                    ag.saturating_add(48),
                    ab.saturating_add(48),
                )
            } else {
                // Subtil dégradé vertical
                let shade = 1.0 - (ny - 0.08).clamp(0.0, 0.84) * 0.24;
                (
                    (ar as f32 * shade).clamp(0.0, 255.0) as u8,
                    (ag as f32 * shade).clamp(0.0, 255.0) as u8,
                    (ab as f32 * shade).clamp(0.0, 255.0) as u8,
                )
            };

            let alpha = (aa * 255.0).round() as u8;
            // Bottom-up : la ligne 0 du tampon est la ligne du bas
            let dst_y = s - 1 - y;
            let idx = (dst_y * s + x) * 4;
            out[idx] = b;
            out[idx + 1] = g;
            out[idx + 2] = r;
            out[idx + 3] = alpha;
        }
    }

    out
}

/// Construit un bloc DIB 32 bits ICO/Win32 valide (`BITMAPINFOHEADER` + BGRA bottom-up + masque AND).
pub fn build_icon_dib_bytes(size: u32, accent_rgb: (u8, u8, u8)) -> Vec<u8> {
    let s = size.max(1);
    let bgra = render_shield_bgra(s, accent_rgb);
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
pub fn build_ico_file(sizes: &[u32], accent_rgb: (u8, u8, u8)) -> Vec<u8> {
    let entries: Vec<(u32, Vec<u8>)> = sizes
        .iter()
        .copied()
        .map(|sz| (sz, build_icon_dib_bytes(sz, accent_rgb)))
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

/// Crée un `HICON` Windows net et opaque à partir du DIB 32 bits généré en mémoire.
#[cfg(windows)]
pub fn create_hicon(size: i32, accent_rgb: (u8, u8, u8)) -> windows_sys::Win32::UI::WindowsAndMessaging::HICON {
    use windows_sys::Win32::UI::WindowsAndMessaging::{CreateIconFromResourceEx, LR_DEFAULTCOLOR};

    let sz = size.max(16) as u32;
    let dib = build_icon_dib_bytes(sz, accent_rgb);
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
mod tests {
    use super::*;

    #[test]
    fn icon_dib_and_ico_format_are_valid() {
        let dib = build_icon_dib_bytes(32, (59, 130, 246));
        assert_eq!(i32::from_le_bytes(dib[4..8].try_into().unwrap()), 32);
        assert_eq!(i32::from_le_bytes(dib[8..12].try_into().unwrap()), 64);
        assert_eq!(u16::from_le_bytes(dib[14..16].try_into().unwrap()), 32);
        // Expected: 40 header + 32*32*4 XOR + 32*4 AND
        assert_eq!(dib.len(), 40 + 4096 + 128);

        // Vérifie que des pixels opaques sont bien présents au centre
        let opaque_count = dib[40..40 + 4096]
            .chunks_exact(4)
            .filter(|px| px[3] > 200)
            .count();
        assert!(opaque_count > 300, "icon should have visible shield body");

        let ico = build_ico_file(&[16, 32, 48, 256], (59, 130, 246));
        assert_eq!(&ico[0..4], &[0, 0, 1, 0]);
        assert_eq!(u16::from_le_bytes(ico[4..6].try_into().unwrap()), 4);
    }
}
