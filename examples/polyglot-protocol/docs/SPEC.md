# EchoRPC Protocol Specification

## Wire Framing

EchoRPC frames begin with a 1-byte opcode:

- `OP_PING` (`0x01`): keepalive probe
- `OP_DATA` (`0x02`): application payload (must be non-empty)
- `OP_CLOSE` (`0x03`): graceful stream shutdown

## FFI Slot Geometry

Both Rust and C share `MAX_SLOTS = 16` across the native boundary.
