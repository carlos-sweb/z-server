const std = @import("std");

pub const SESSION_ID_LEN = 51; // "zs_sess_" (8) + 43 base64url chars

pub fn generateSessionId(allocator: std.mem.Allocator, io: std.Io) ![]u8 {
    var rand_raw: [32]u8 = undefined;
    io.random(&rand_raw);
    defer std.crypto.secureZero(u8, &rand_raw);

    var b64: [43]u8 = undefined;
    _ = std.base64.url_safe_no_pad.Encoder.encode(&b64, &rand_raw);

    return std.fmt.allocPrint(allocator, "zs_sess_{s}", .{b64});
}

pub fn hashSessionId(session_id: []const u8, pepper: *const [32]u8) [64]u8 {
    var hmac_out: [32]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&hmac_out, session_id, pepper);
    return std.fmt.bytesToHex(hmac_out, .lower);
}

pub fn parseSessionPepper(spec: ?[]const u8) !([32]u8) {
    const raw = blk: {
        if (spec) |s| break :blk s;
        if (std.c.getenv("Z_SERVER_SESSION_PEPPER")) |ptr| {
            break :blk std.mem.span(ptr);
        }
        return error.MissingSessionPepper;
    };

    const trimmed = std.mem.trim(u8, raw, " \r\n\t");

    var pepper: [32]u8 = undefined;
    if (trimmed.len == 64) {
        _ = std.fmt.hexToBytes(&pepper, trimmed) catch return error.InvalidSessionPepper;
        return pepper;
    } else if (trimmed.len == 44) {
        _ = std.base64.standard.Decoder.decode(&pepper, trimmed) catch return error.InvalidSessionPepper;
        return pepper;
    } else if (trimmed.len == 43) {
        _ = std.base64.url_safe_no_pad.Decoder.decode(&pepper, trimmed) catch return error.InvalidSessionPepper;
        return pepper;
    }
    return error.InvalidSessionPepper;
}
