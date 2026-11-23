const std = @import("std");

pub const MIN_VERIFIER_LEN = 43;
pub const MAX_VERIFIER_LEN = 128;
pub const S256_CHALLENGE_LEN = 43;

/// RFC 7636 §4.1: code_verifier = 43..128 of [A-Z] / [a-z] / [0-9] / "-" / "." / "_" / "~"
pub fn isValidCodeVerifier(verifier: []const u8) bool {
    if (verifier.len < MIN_VERIFIER_LEN or verifier.len > MAX_VERIFIER_LEN) return false;
    for (verifier) |c| {
        const ok = std.ascii.isAlphanumeric(c) or c == '-' or c == '.' or c == '_' or c == '~';
        if (!ok) return false;
    }
    return true;
}

/// RFC 7636 §4.2: Base64url-encoded challenge (unpadded, 43..128 chars)
pub fn isValidCodeChallenge(challenge: []const u8) bool {
    if (challenge.len < MIN_VERIFIER_LEN or challenge.len > MAX_VERIFIER_LEN) return false;
    for (challenge) |c| {
        const ok = std.ascii.isAlphanumeric(c) or c == '-' or c == '_';
        if (!ok) return false;
    }
    return true;
}

pub fn computeS256Challenge(verifier: []const u8, out: *[S256_CHALLENGE_LEN]u8) void {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(verifier, &digest, .{});
    _ = std.base64.url_safe_no_pad.Encoder.encode(out, &digest);
}

pub fn verifyS256(verifier: []const u8, challenge: []const u8) bool {
    if (!isValidCodeVerifier(verifier)) return false;
    if (challenge.len != S256_CHALLENGE_LEN) return false;
    if (!isValidCodeChallenge(challenge)) return false;

    var expected: [S256_CHALLENGE_LEN]u8 = undefined;
    computeS256Challenge(verifier, &expected);

    const chal_arr: *const [S256_CHALLENGE_LEN]u8 = @ptrCast(challenge.ptr);
    return std.crypto.timing_safe.eql([S256_CHALLENGE_LEN]u8, expected, chal_arr.*);
}

pub fn verify(method: []const u8, verifier: []const u8, challenge: []const u8, allow_plain: bool) bool {
    if (std.mem.eql(u8, method, "S256")) {
        return verifyS256(verifier, challenge);
    }
    if (allow_plain and std.mem.eql(u8, method, "plain")) {
        if (!isValidCodeVerifier(verifier)) return false;
        if (verifier.len != challenge.len) return false;
        var diff: u8 = 0;
        for (verifier, challenge) |a, b| {
            diff |= a ^ b;
        }
        return diff == 0;
    }
    return false;
}
