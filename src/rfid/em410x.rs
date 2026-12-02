//! Pure-Rust EM410x 125 kHz ASK/Manchester demodulator and waveform synthesizer.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Em410xCard {
    /// Full 40-bit EM410x ID (5 bytes, stored in low 40 bits).
    pub id_40bit: u64,
    /// Detected bit clock (typically 64 or 32 carrier cycles per bit).
    pub clock: u8,
    /// Whether the ASK signal was inverted.
    pub inverted: bool,
}

impl Em410xCard {
    pub fn hex_id(&self) -> String {
        format!("{:010X}", self.id_40bit & 0xFF_FFFF_FFFF)
    }

    /// Version / customer byte (top 8 bits of 40-bit ID).
    pub fn version_byte(&self) -> u8 {
        ((self.id_40bit >> 32) & 0xFF) as u8
    }

    /// Standard 8H10D decimal card number printed on most Chinese EM410x ID cards.
    pub fn dec_10digit(&self) -> String {
        format!("{:010}", (self.id_40bit & 0xFFFF_FFFF) as u32)
    }

    /// Wiegand-26 Facility Code (bits 16..23) and Card Number (bits 0..15).
    pub fn wiegand26(&self) -> (u8, u16) {
        let fc = ((self.id_40bit >> 16) & 0xFF) as u8;
        let cn = (self.id_40bit & 0xFFFF) as u16;
        (fc, cn)
    }

    /// Encode the 64-bit EM410x transmission frame (9 header 1s + 10x(4 data + 1 row parity) + 4 col parity + 0 stop).
    pub fn to_64bit_frame(&self) -> u64 {
        let mut bits = [0u8; 64];
        for b in bits.iter_mut().take(9) {
            *b = 1;
        }
        let mut col_parity = [0u8; 4];
        let mut pos = 9;
        for nibble_idx in (0..10).rev() {
            let nibble = ((self.id_40bit >> (nibble_idx * 4)) & 0x0F) as u8;
            let b3 = (nibble >> 3) & 1;
            let b2 = (nibble >> 2) & 1;
            let b1 = (nibble >> 1) & 1;
            let b0 = nibble & 1;
            bits[pos] = b3;
            bits[pos + 1] = b2;
            bits[pos + 2] = b1;
            bits[pos + 3] = b0;
            bits[pos + 4] = b3 ^ b2 ^ b1 ^ b0;
            col_parity[0] ^= b3;
            col_parity[1] ^= b2;
            col_parity[2] ^= b1;
            col_parity[3] ^= b0;
            pos += 5;
        }
        bits[59] = col_parity[0];
        bits[60] = col_parity[1];
        bits[61] = col_parity[2];
        bits[62] = col_parity[3];
        bits[63] = 0;

        let mut word = 0u64;
        for b in bits {
            word = (word << 1) | (b as u64);
        }
        word
    }

    /// T5577 Block 1 (high 32 bits) and Block 2 (low 32 bits) for this EM410x ID.
    pub fn t5577_blocks(&self) -> (u32, u32, u32) {
        let frame = self.to_64bit_frame();
        let block0 = match self.clock {
            32 => 0x0010_8040, // RF/32, Manchester, MaxBlk=2
            40 => 0x0012_8040,
            _ => 0x0014_8040, // RF/64, Manchester, MaxBlk=2 (standard)
        };
        let block1 = (frame >> 32) as u32;
        let block2 = (frame & 0xFFFF_FFFF) as u32;
        (block0, block1, block2)
    }
}

/// Parse a 10-hex-character (5-byte) EM410x ID string.
pub fn parse_em410x_id(input: &str) -> Result<u64, String> {
    let cleaned: String = input
        .trim()
        .strip_prefix("0x")
        .or_else(|| input.trim().strip_prefix("0X"))
        .unwrap_or(input.trim())
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':' && *c != '-')
        .collect();

    if cleaned.len() != 10 {
        return Err(format!(
            "EM410x 卡号必须为 10 位十六进制数 (5 字节，例如 0F0368568B)，当前 {} 位",
            cleaned.len()
        ));
    }
    u64::from_str_radix(&cleaned, 16)
        .map_err(|_| format!("无效的十六进制 EM410x 卡号: '{}'", cleaned))
}

/// Demodulate an EM410x 40-bit ID from Proxmark3 125 kHz centered ADC samples (`-128..127`).
pub fn demod_em410x(samples: &[i16]) -> Option<Em410xCard> {
    if samples.len() < 2048 {
        return None;
    }

    // Check signal dynamic range to filter out empty antenna noise.
    let (mut min_v, mut max_v) = (i16::MAX, i16::MIN);
    let mut sum: i64 = 0;
    for &s in samples {
        if s < min_v {
            min_v = s;
        }
        if s > max_v {
            max_v = s;
        }
        sum += s as i64;
    }
    if (max_v - min_v) < 10 {
        return None;
    }

    // Remove DC offset and apply light 3-tap smoothing to suppress carrier ripple.
    let mean = (sum / samples.len() as i64) as f32;
    let mut smooth = Vec::with_capacity(samples.len());
    for i in 0..samples.len() {
        let prev = samples[i.saturating_sub(1)] as f32 - mean;
        let curr = samples[i] as f32 - mean;
        let next = samples[(i + 1).min(samples.len() - 1)] as f32 - mean;
        smooth.push((prev + 2.0 * curr + next) * 0.25);
    }

    // Try standard EM410x bit clocks (RF/64 is most common, followed by RF/32, RF/40, RF/16).
    for &clk in &[64usize, 32, 40, 16] {
        if smooth.len() < clk * 70 {
            continue;
        }
        let half = clk / 2;
        // Find phase offset maximizing Manchester mid-bit transition energy.
        let test_bits = ((smooth.len() - clk) / clk).min(128);
        let step = if clk >= 32 { 2 } else { 1 };
        let mut best_offset = 0usize;
        let mut best_score = -1.0f32;

        for offset in (0..clk).step_by(step) {
            let mut score = 0.0f32;
            for b in 0..test_bits {
                let start = offset + b * clk;
                let mid = start + half;
                let end = start + clk;
                if end > smooth.len() {
                    break;
                }
                let s1: f32 = smooth[start..mid].iter().sum();
                let s2: f32 = smooth[mid..end].iter().sum();
                score += (s1 - s2).abs();
            }
            if score > best_score {
                best_score = score;
                best_offset = offset;
            }
        }

        // Decode Manchester bit stream at optimal offset (also try +/- quarter-bit nudges).
        for nudge in [0isize, -(half as isize / 4), (half as isize / 4)] {
            let off = ((best_offset as isize + nudge).rem_euclid(clk as isize)) as usize;
            let total_bits = (smooth.len().saturating_sub(off)) / clk;
            if total_bits < 64 {
                continue;
            }
            let mut bits = Vec::with_capacity(total_bits);
            for b in 0..total_bits {
                let start = off + b * clk;
                let mid = start + half;
                let end = start + clk;
                // Trim 15% around transition edges to avoid edge jitter
                let margin = (half / 6).max(1);
                let s1: f32 = smooth[start + margin..mid.saturating_sub(margin).max(start + margin + 1)]
                    .iter()
                    .sum();
                let s2: f32 = smooth[mid + margin..end.saturating_sub(margin).max(mid + margin + 1)]
                    .iter()
                    .sum();
                bits.push(if s1 > s2 { 1u8 } else { 0u8 });
            }

            if let Some(id) = find_em410x_in_bits(&bits) {
                return Some(Em410xCard {
                    id_40bit: id,
                    clock: clk as u8,
                    inverted: false,
                });
            }

            let inv_bits: Vec<u8> = bits.iter().map(|&b| b ^ 1).collect();
            if let Some(id) = find_em410x_in_bits(&inv_bits) {
                return Some(Em410xCard {
                    id_40bit: id,
                    clock: clk as u8,
                    inverted: true,
                });
            }
        }
    }

    None
}

/// Scan a decoded bitstream for a valid 64-bit EM410x frame with passing row & column parity.
fn find_em410x_in_bits(bits: &[u8]) -> Option<u64> {
    if bits.len() < 64 {
        return None;
    }
    for i in 0..=bits.len() - 64 {
        // Header: 9 consecutive 1s
        if !bits[i..i + 9].iter().all(|&b| b == 1) {
            continue;
        }
        // Stop bit must be 0
        if bits[i + 63] != 0 {
            continue;
        }

        let mut col_parity = [0u8; 4];
        let mut id: u64 = 0;
        let mut valid = true;

        for row in 0..10 {
            let base = i + 9 + row * 5;
            let b3 = bits[base];
            let b2 = bits[base + 1];
            let b1 = bits[base + 2];
            let b0 = bits[base + 3];
            let rp = bits[base + 4];
            if (b3 ^ b2 ^ b1 ^ b0) != rp {
                valid = false;
                break;
            }
            col_parity[0] ^= b3;
            col_parity[1] ^= b2;
            col_parity[2] ^= b1;
            col_parity[3] ^= b0;
            let nibble = ((b3 << 3) | (b2 << 2) | (b1 << 1) | b0) as u64;
            id = (id << 4) | nibble;
        }
        if !valid || id == 0 {
            continue;
        }

        // Verify 4 column parity bits
        if bits[i + 59] == col_parity[0]
            && bits[i + 60] == col_parity[1]
            && bits[i + 61] == col_parity[2]
            && bits[i + 62] == col_parity[3]
        {
            return Some(id);
        }
    }
    None
}

/// Construct Proxmark3 LF simulation sample bytes (`CMD_LF_UPLOAD_SIM_SAMPLES`) for an EM410x ID.
/// Matches `em410x_construct_emul_graph` in `cmdlfem410x.c` (Manchester encoding).
pub fn build_em410x_sim_samples(id_40bit: u64, clock: u8, gap: u8) -> Vec<u8> {
    let card = Em410xCard {
        id_40bit,
        clock,
        inverted: false,
    };
    let frame = card.to_64bit_frame();
    let clk = clock.max(16) as usize;
    let half = clk / 2;

    let mut samples = Vec::with_capacity((gap as usize + 64) * clk);
    // Optional leading gap zeros
    for _ in 0..(gap as usize * clk) {
        samples.push(0);
    }
    // Emit 64 Manchester-encoded bits (high=1, low=0 for FPGA bit simulation)
    for bit_idx in (0..64).rev() {
        let bit = ((frame >> bit_idx) & 1) as u8;
        let (first, second) = if bit == 1 { (0u8, 1u8) } else { (1u8, 0u8) };
        for _ in 0..half {
            samples.push(first);
        }
        for _ in 0..(clk - half) {
            samples.push(second);
        }
    }
    samples
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_em410x_demod_rf64_and_rf32() {
        let target_id: u64 = 0x0F_0368_568B;
        for &clk in &[64u8, 32u8] {
            let sim = build_em410x_sim_samples(target_id, clk, 4);
            // Repeat 3 frames as realistic continuous ADC capture centered around 0
            let mut adc: Vec<i16> = Vec::new();
            for _ in 0..3 {
                for &s in &sim {
                    adc.push(if s == 1 { 85 } else { -85 });
                }
            }
            let decoded = demod_em410x(&adc).expect("should decode synthesized EM410x");
            assert_eq!(decoded.id_40bit, target_id);
            assert_eq!(decoded.clock, clk);
        }
    }

    #[test]
    fn roundtrip_em410x_inverted_with_phase_shift() {
        let target_id: u64 = 0x12_3456_789A;
        let sim = build_em410x_sim_samples(target_id, 64, 0);
        let mut adc: Vec<i16> = vec![0; 19]; // non-zero phase shift
        for _ in 0..3 {
            for &s in &sim {
                // Inverted amplitude with DC bias
                adc.push(if s == 1 { -60 + 12 } else { 70 + 12 });
            }
        }
        let decoded = demod_em410x(&adc).expect("should decode inverted EM410x");
        assert_eq!(decoded.id_40bit, target_id);
        assert_eq!(decoded.hex_id(), "123456789A");
    }
}
