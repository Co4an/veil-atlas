// EchoRPC Wire Codec (Rust core)

pub const OP_PING: u8 = 0x01;
pub const OP_DATA: u8 = 0x02;
pub const OP_CLOSE: u8 = 0x03;

const MAX_SLOTS: usize = 16;

pub struct FrameHeader {
    pub opcode: u8,
    pub stream_id: u32,
    pub length: u16,
}

// @atlas:contract echorpc.slot_geometry
// @atlas:why Keep MAX_SLOTS synchronized with c/slot_table.h to avoid out-of-bounds FFI reads.
pub fn validate_slot(slot_idx: usize) -> bool {
    slot_idx < MAX_SLOTS
}

pub fn parse_query_param(key: &str) -> Option<&'static str> {
    match key {
        "timeout" => Some("timeout"),
        "retry" => Some("retry"),
        _ => None,
    }
}

// @atlas:why Always reject zero-length OP_DATA frames before allocating payload buffers.
pub fn process_frame(hdr: &FrameHeader, payload: &[u8]) -> Result<(), &'static str> {
    if !validate_slot(hdr.stream_id as usize % MAX_SLOTS) {
        return Err("invalid slot");
    }
    match hdr.opcode {
        OP_PING => Ok(()),
        OP_DATA => {
            if payload.is_empty() {
                return Err("empty data frame");
            }
            Ok(())
        }
        OP_CLOSE => Ok(()),
        _ => Err("unknown opcode"),
    }
}
