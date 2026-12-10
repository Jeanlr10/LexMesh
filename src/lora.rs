use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Conservative LoRa MTU (fits SF7-SF10 cleanly on 915 MHz US / 868 MHz EU).
pub const LORA_MTU_BYTES: usize = 200;
/// 10-byte framing header: msg_id (4) + chunk_idx (2) + total_chunks (2) + crc16 (2).
pub const LORA_HEADER_BYTES: usize = 10;
pub const LORA_MAX_CHUNK_DATA: usize = LORA_MTU_BYTES - LORA_HEADER_BYTES;

#[derive(Debug, Error)]
pub enum LoraError {
    #[error("empty frame set")]
    EmptyFrames,
    #[error("CRC-16 mismatch on chunk {0}")]
    CrcMismatch(u16),
    #[error("mismatched message IDs in reassembly buffer")]
    MessageIdMismatch,
    #[error("incomplete frame set: expected {expected} chunks, got {actual}")]
    Incomplete { expected: u16, actual: usize },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LoraFrame {
    pub msg_id: u32,
    pub chunk_idx: u16,
    pub total_chunks: u16,
    pub crc16: u16,
    pub data: Vec<u8>,
}

impl LoraFrame {
    pub fn wire_size(&self) -> usize {
        LORA_HEADER_BYTES + self.data.len()
    }
}

#[derive(Clone, Debug)]
pub struct LoraStats {
    pub payload_bytes: usize,
    pub frame_count: usize,
    pub total_wire_bytes: usize,
    /// Approximate airtime in seconds at SF7 / 125 kHz (~5,470 bps).
    pub airtime_sf7_secs: f64,
    /// Approximate airtime in seconds at SF12 / 125 kHz (~293 bps, max range).
    pub airtime_sf12_secs: f64,
}

/// CRC-16/CCITT-FALSE checksum for detecting radio corruption per LoRa chunk.
pub fn crc16_ccitt(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in data {
        crc ^= (byte as u16) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

pub fn fragment(payload: &[u8]) -> Vec<LoraFrame> {
    let hash = blake3::hash(payload);
    let msg_id = u32::from_be_bytes(hash.as_bytes()[..4].try_into().unwrap());
    let chunks: Vec<&[u8]> = if payload.is_empty() {
        vec![&[]]
    } else {
        payload.chunks(LORA_MAX_CHUNK_DATA).collect()
    };
    let total_chunks = chunks.len() as u16;

    chunks
        .into_iter()
        .enumerate()
        .map(|(i, chunk)| LoraFrame {
            msg_id,
            chunk_idx: i as u16,
            total_chunks,
            crc16: crc16_ccitt(chunk),
            data: chunk.to_vec(),
        })
        .collect()
}

pub fn reassemble(frames: &[LoraFrame]) -> Result<Vec<u8>, LoraError> {
    if frames.is_empty() {
        return Err(LoraError::EmptyFrames);
    }
    let msg_id = frames[0].msg_id;
    let total_chunks = frames[0].total_chunks;

    let mut ordered: Vec<Option<&[u8]>> = vec![None; total_chunks as usize];
    for frame in frames {
        if frame.msg_id != msg_id || frame.total_chunks != total_chunks {
            return Err(LoraError::MessageIdMismatch);
        }
        if crc16_ccitt(&frame.data) != frame.crc16 {
            return Err(LoraError::CrcMismatch(frame.chunk_idx));
        }
        let idx = frame.chunk_idx as usize;
        if idx < ordered.len() {
            ordered[idx] = Some(&frame.data);
        }
    }

    let mut out = Vec::new();
    let mut present = 0usize;
    for slot in ordered {
        if let Some(bytes) = slot {
            out.extend_from_slice(bytes);
            present += 1;
        }
    }
    if present != total_chunks as usize {
        return Err(LoraError::Incomplete {
            expected: total_chunks,
            actual: present,
        });
    }
    Ok(out)
}

pub fn estimate_lora_stats(payload: &[u8]) -> LoraStats {
    let frames = fragment(payload);
    let total_wire_bytes: usize = frames.iter().map(|f| f.wire_size()).sum();
    let total_bits = (total_wire_bytes * 8) as f64;
    // Include small per-frame preamble/PHY overhead (~16 bytes equivalent per packet).
    let phy_bits = (frames.len() * 16 * 8) as f64;
    LoraStats {
        payload_bytes: payload.len(),
        frame_count: frames.len(),
        total_wire_bytes,
        airtime_sf7_secs: (total_bits + phy_bits) / 5_470.0,
        airtime_sf12_secs: (total_bits + phy_bits) / 293.0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragment_and_reassemble_out_of_order() {
        let payload = vec![0xAB; 740]; // typical Falcon-512 signed tx size
        let mut frames = fragment(&payload);
        assert_eq!(frames.len(), 4);
        assert!(frames.iter().all(|f| f.wire_size() <= LORA_MTU_BYTES));

        frames.reverse(); // simulate out-of-order LoRa mesh delivery
        let recovered = reassemble(&frames).expect("reassembly succeeds");
        assert_eq!(recovered, payload);

        // Tamper a single byte and confirm CRC-16 catches it
        frames[0].data[0] ^= 0x01;
        assert!(matches!(reassemble(&frames), Err(LoraError::CrcMismatch(_))));
    }
}
