//! QR codes for share links. Generation only: a camera and a decoder belong to
//! the platform, not to the synchronous client.

use qrcodegen::{QrCode, QrCodeEcc};

const SCALE: usize = 8;
const BORDER: usize = 4;

/// Renders `text` as an 8-bit grayscale PNG. The quiet zone is part of the
/// image so a caller can draw it at any size without clipping the finder
/// patterns.
///
/// # Errors
///
/// Returns the encoder's message when the payload does not fit a QR symbol.
#[allow(clippy::cast_possible_wrap)]
pub fn raster(text: &str) -> Result<([usize; 2], Vec<u8>), String> {
    let code = QrCode::encode_text(text, QrCodeEcc::Medium).map_err(|error| error.to_string())?;
    let size = usize::try_from(code.size()).map_err(|error| error.to_string())?;
    let dimension = (size + BORDER * 2) * SCALE;
    let mut pixels = vec![255u8; dimension * dimension];
    for y in 0..size {
        for x in 0..size {
            if code.get_module(x as i32, y as i32) {
                let left = (x + BORDER) * SCALE;
                let top = (y + BORDER) * SCALE;
                for row in top..top + SCALE {
                    let start = row * dimension + left;
                    pixels[start..start + SCALE].fill(0);
                }
            }
        }
    }
    Ok(([dimension, dimension], pixels))
}

/// Renders `text` as an 8-bit grayscale PNG, from the same raster [`raster`] draws.
#[allow(clippy::cast_possible_wrap)]
pub fn png(text: &str) -> Result<Vec<u8>, String> {
    let ([width, height], pixels) = raster(text)?;
    let dimension = width;
    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(
            &mut out,
            u32::try_from(dimension).map_err(|error| error.to_string())?,
            u32::try_from(dimension).map_err(|error| error.to_string())?,
        );
        encoder.set_color(png::ColorType::Grayscale);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().map_err(|error| error.to_string())?;
        writer
            .write_image_data(&pixels)
            .map_err(|error| error.to_string())?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::png;

    #[test]
    fn a_share_link_becomes_a_png() {
        let bytes = png("vless://00000000-0000-0000-0000-000000000000@example.com:443").unwrap();
        assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n");
        assert!(bytes.len() > 1000);
    }

    #[test]
    fn a_payload_that_cannot_fit_is_an_error() {
        assert!(png(&"x".repeat(10_000)).is_err());
    }

    #[test]
    fn the_raster_is_square_with_both_values() {
        let ([width, height], pixels) =
            super::raster("vless://00000000-0000-0000-0000-000000000000@example.com:443")
                .expect("raster");
        assert_eq!(width, height);
        assert_eq!(pixels.len(), width * height);
        assert!(pixels.contains(&0));
        assert!(pixels.contains(&255));
    }
}
