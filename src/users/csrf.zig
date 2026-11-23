const std = @import("std");
const session = @import("session.zig");

pub const CSRF_NONCE_B64_LEN = 32; // 24 random bytes -> 32 base64url chars
pub const CSRF_SIG_HEX_LEN = 64; // HMAC-SHA256 hex digest
pub const CSRF_TOKEN_LEN = CSRF_NONCE_B64_LEN + 1 + CSRF_SIG_HEX_LEN; // "<nonce>.<sig>"

/// Generates a CSRF token cryptographically bound to `session_id`:
/// `<32-char base64url nonce>.<64-char hex HMAC-SHA256(pepper, session_hash + ":" + nonce)>`.
pub fn generateCsrfToken(
    allocator: std.mem.Allocator,
    io: std.Io,
    session_id: []const u8,
    pepper: *const [32]u8,
) ![]u8 {
    var nonce_raw: [24]u8 = undefined;
    io.random(&nonce_raw);
    defer std.crypto.secureZero(u8, &nonce_raw);

    var nonce_b64: [CSRF_NONCE_B64_LEN]u8 = undefined;
    _ = std.base64.url_safe_no_pad.Encoder.encode(&nonce_b64, &nonce_raw);

    const sig_hex = computeCsrfMac(session_id, &nonce_b64, pepper);
    return std.fmt.allocPrint(allocator, "{s}.{s}", .{ nonce_b64, sig_hex });
}

/// Verifies a double-submit CSRF token in constant time:
/// 1) `cookie_token` and `header_token` must have exact expected length and match in constant time.
/// 2) The embedded HMAC-SHA256 signature must match `session_id` + `nonce` under `pepper`.
pub fn verifyCsrfToken(
    cookie_token: []const u8,
    header_token: []const u8,
    session_id: []const u8,
    pepper: *const [32]u8,
) bool {
    if (cookie_token.len != CSRF_TOKEN_LEN or header_token.len != CSRF_TOKEN_LEN) {
        return false;
    }
    if (cookie_token[CSRF_NONCE_B64_LEN] != '.') {
        return false;
    }

    const cookie_arr: *const [CSRF_TOKEN_LEN]u8 = @ptrCast(cookie_token.ptr);
    const header_arr: *const [CSRF_TOKEN_LEN]u8 = @ptrCast(header_token.ptr);
    if (!std.crypto.timing_safe.eql([CSRF_TOKEN_LEN]u8, cookie_arr.*, header_arr.*)) {
        return false;
    }

    const nonce = cookie_token[0..CSRF_NONCE_B64_LEN];
    const sig_hex: *const [CSRF_SIG_HEX_LEN]u8 = @ptrCast(cookie_token[CSRF_NONCE_B64_LEN + 1 ..].ptr);
    const expected_hex = computeCsrfMac(session_id, nonce, pepper);

    return std.crypto.timing_safe.eql([CSRF_SIG_HEX_LEN]u8, sig_hex.*, expected_hex);
}

fn computeCsrfMac(
    session_id: []const u8,
    nonce: []const u8,
    pepper: *const [32]u8,
) [CSRF_SIG_HEX_LEN]u8 {
    const sess_hash = session.hashSessionId(session_id, pepper);
    var hmac = std.crypto.auth.hmac.sha2.HmacSha256.init(pepper);
    hmac.update(&sess_hash);
    hmac.update(":");
    hmac.update(nonce);
    var mac: [32]u8 = undefined;
    hmac.final(&mac);
    return std.fmt.bytesToHex(mac, .lower);
}
