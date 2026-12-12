package echorpc;

public final class WireProto {
    public static final byte OP_PING = 0x01;
    public static final byte OP_DATA = 0x02;
    public static final byte OP_CLOSE = 0x03;

    private WireProto() {}

    public static byte[] encodeFrame(byte opcode, int streamId) {
        return encodeFrame(opcode, streamId, new byte[0]);
    }

    public static byte[] encodeFrame(byte opcode, int streamId, byte[] payload) {
        byte[] out = new byte[4 + payload.length];
        out[0] = opcode;
        out[1] = (byte) ((streamId >>> 8) & 0xFF);
        out[2] = (byte) (streamId & 0xFF);
        out[3] = (byte) (payload.length & 0xFF);
        System.arraycopy(payload, 0, out, 4, payload.length);
        return out;
    }

    public static boolean isKnownOpcode(byte opcode) {
        return opcode == OP_PING || opcode == OP_DATA || opcode == OP_CLOSE;
    }
}
