const std = @import("std");
const z_server_db = @import("z_server_db");
const session = @import("session.zig");

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32Encode(allocator: std.mem.Allocator, data: []const u8) ![]u8 {
    if (data.len == 0) return allocator.alloc(u8, 0);
    const out_len = ((data.len * 8) + 4) / 5;
    var out = try allocator.alloc(u8, out_len);
    var buffer: u32 = 0;
    var bits_left: u5 = 0;
    var idx: usize = 0;
    for (data) |b| {
        buffer = (buffer << 8) | b;
        bits_left += 8;
        while (bits_left >= 5) {
            bits_left -= 5;
            out[idx] = BASE32_ALPHABET[@as(usize, (buffer >> bits_left) & 0x1f)];
            idx += 1;
        }
    }
    if (bits_left > 0) {
        out[idx] = BASE32_ALPHABET[@as(usize, (buffer << (@as(u5, 5) - bits_left)) & 0x1f)];
        idx += 1;
    }
    return out[0..idx];
}

pub fn base32Decode(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    var out = try allocator.alloc(u8, (input.len * 5) / 8 + 1);
    errdefer allocator.free(out);
    var buffer: u32 = 0;
    var bits_left: u5 = 0;
    var idx: usize = 0;
    for (input) |raw_c| {
        if (raw_c == '=' or raw_c == ' ' or raw_c == '-') continue;
        const c = std.ascii.toUpper(raw_c);
        const val: u32 = if (c >= 'A' and c <= 'Z')
            c - 'A'
        else if (c >= '2' and c <= '7')
            (c - '2') + 26
        else
            return error.InvalidBase32;

        buffer = (buffer << 5) | val;
        bits_left += 5;
        if (bits_left >= 8) {
            bits_left -= 8;
            out[idx] = @intCast((buffer >> bits_left) & 0xff);
            idx += 1;
        }
    }
    return allocator.realloc(out, idx);
}

/// RFC 4226 / RFC 6238 TOTP (6 digits, 30s step, HMAC-SHA1)
pub fn computeTotp(secret_bytes: []const u8, time_step: u64) u32 {
    var counter: [8]u8 = undefined;
    std.mem.writeInt(u64, &counter, time_step, .big);

    var mac: [20]u8 = undefined;
    std.crypto.auth.hmac.HmacSha1.create(&mac, &counter, secret_bytes);

    const offset: usize = @intCast(mac[19] & 0x0f);
    const bin_code: u32 =
        (@as(u32, mac[offset] & 0x7f) << 24) |
        (@as(u32, mac[offset + 1]) << 16) |
        (@as(u32, mac[offset + 2]) << 8) |
        @as(u32, mac[offset + 3]);

    return bin_code % 1_000_000;
}

pub fn verifyTotpCode(secret_bytes: []const u8, code_str: []const u8, unix_time: i64, last_step: i64) ?i64 {
    if (code_str.len != 6) return null;
    const target = std.fmt.parseInt(u32, code_str, 10) catch return null;
    if (unix_time < 0) return null;

    const current_step: i64 = @divFloor(unix_time, 30);
    const deltas = [_]i64{ -1, 0, 1 };
    for (deltas) |d| {
        const step = current_step + d;
        if (step < 0 or step <= last_step) continue;
        const expected = computeTotp(secret_bytes, @intCast(step));
        var a_buf: [6]u8 = undefined;
        var b_buf: [6]u8 = undefined;
        _ = std.fmt.bufPrint(&a_buf, "{d:0>6}", .{expected}) catch continue;
        _ = std.fmt.bufPrint(&b_buf, "{d:0>6}", .{target}) catch continue;
        if (std.crypto.timing_safe.eql([6]u8, a_buf, b_buf)) {
            return step;
        }
    }
    return null;
}

pub fn initSchema(pool: *z_server_db.Pool) !void {
    var lease = try pool.acquire();
    defer lease.release();

    try lease.conn.exec(
        \\CREATE TABLE IF NOT EXISTS user_mfa (
        \\    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
        \\    secret_b32 TEXT NOT NULL,
        \\    enabled INTEGER NOT NULL DEFAULT 0,
        \\    last_totp_step INTEGER NOT NULL DEFAULT 0,
        \\    recovery_hashes TEXT NOT NULL DEFAULT '[]',
        \\    created_at INTEGER NOT NULL DEFAULT (unixepoch())
        \\);
    );

    try lease.conn.exec(
        \\CREATE TABLE IF NOT EXISTS mfa_challenges (
        \\    token_hash TEXT PRIMARY KEY,
        \\    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        \\    expires_at INTEGER NOT NULL,
        \\    attempts INTEGER NOT NULL DEFAULT 0,
        \\    used INTEGER NOT NULL DEFAULT 0,
        \\    created_at INTEGER NOT NULL DEFAULT (unixepoch())
        \\);
    );
    try lease.conn.exec("CREATE INDEX IF NOT EXISTS idx_mfa_challenges_exp ON mfa_challenges(expires_at);");
}

pub const SetupResult = struct {
    secret_b32: []u8,
    otpauth_uri: []u8,
    recovery_codes: [][]u8,

    pub fn deinit(self: *SetupResult, allocator: std.mem.Allocator) void {
        allocator.free(self.secret_b32);
        allocator.free(self.otpauth_uri);
        for (self.recovery_codes) |c| allocator.free(c);
        allocator.free(self.recovery_codes);
    }
};

pub fn setupTotp(
    allocator: std.mem.Allocator,
    io: std.Io,
    pool: *z_server_db.Pool,
    pepper: *const [32]u8,
    user_id: i64,
    email: []const u8,
    issuer: []const u8,
) !SetupResult {
    var raw_secret: [20]u8 = undefined;
    io.random(&raw_secret);
    defer std.crypto.secureZero(u8, &raw_secret);

    const secret_b32 = try base32Encode(allocator, &raw_secret);
    errdefer allocator.free(secret_b32);

    const otpauth_uri = try std.fmt.allocPrint(
        allocator,
        "otpauth://totp/{s}:{s}?secret={s}&issuer={s}&algorithm=SHA1&digits=6&period=30",
        .{ issuer, email, secret_b32, issuer },
    );
    errdefer allocator.free(otpauth_uri);

    // Generate 8 recovery codes ("XXXX-XXXX")
    const recovery_codes = try allocator.alloc([]u8, 8);
    var hashes = try allocator.alloc([64]u8, 8);
    defer allocator.free(hashes);
    var hashes_slices: [8][]const u8 = undefined;
    var created_count: usize = 0;
    errdefer {
        for (0..created_count) |i| allocator.free(recovery_codes[i]);
        allocator.free(recovery_codes);
    }

    for (0..8) |i| {
        var r: [4]u8 = undefined;
        io.random(&r);
        const h = std.fmt.bytesToHex(r, .upper);
        recovery_codes[i] = try std.fmt.allocPrint(allocator, "{s}-{s}", .{ h[0..4], h[4..8] });
        created_count += 1;
        hashes[i] = session.hashSessionId(recovery_codes[i], pepper);
        hashes_slices[i] = &hashes[i];
    }

    const hashes_json = try std.json.Stringify.valueAlloc(allocator, &hashes_slices, .{});
    defer allocator.free(hashes_json);

    var lease = try pool.acquire();
    defer lease.release();

    var stmt = try lease.conn.prepare(
        \\INSERT INTO user_mfa (user_id, secret_b32, enabled, last_totp_step, recovery_hashes)
        \\VALUES (?, ?, 0, 0, ?)
        \\ON CONFLICT(user_id) DO UPDATE SET
        \\  secret_b32 = excluded.secret_b32,
        \\  enabled = 0,
        \\  last_totp_step = 0,
        \\  recovery_hashes = excluded.recovery_hashes;
    );
    defer stmt.finalize();
    try stmt.bindInt64(1, user_id);
    try stmt.bindText(2, secret_b32);
    try stmt.bindText(3, hashes_json);
    _ = try stmt.step();

    return .{
        .secret_b32 = secret_b32,
        .otpauth_uri = otpauth_uri,
        .recovery_codes = recovery_codes,
    };
}

pub fn confirmAndEnableTotp(
    allocator: std.mem.Allocator,
    pool: *z_server_db.Pool,
    user_id: i64,
    code: []const u8,
    unix_time: i64,
) !bool {
    var lease = try pool.acquire();
    defer lease.release();

    var stmt = try lease.conn.prepare("SELECT secret_b32, last_totp_step FROM user_mfa WHERE user_id = ? LIMIT 1;");
    defer stmt.finalize();
    try stmt.bindInt64(1, user_id);
    if ((try stmt.step()) != .row) return false;

    const secret_b32 = try stmt.copyText(0, allocator);
    defer allocator.free(secret_b32);
    const last_step = stmt.columnInt64(1);

    const secret_bytes = try base32Decode(allocator, secret_b32);
    defer {
        std.crypto.secureZero(u8, secret_bytes);
        allocator.free(secret_bytes);
    }

    const accepted_step = verifyTotpCode(secret_bytes, code, unix_time, last_step) orelse return false;

    var upd = try lease.conn.prepare("UPDATE user_mfa SET enabled = 1, last_totp_step = ? WHERE user_id = ?;");
    defer upd.finalize();
    try upd.bindInt64(1, accepted_step);
    try upd.bindInt64(2, user_id);
    _ = try upd.step();
    return true;
}

pub fn isMfaEnabled(pool: *z_server_db.Pool, user_id: i64) !bool {
    var lease = try pool.acquire();
    defer lease.release();
    var stmt = try lease.conn.prepare("SELECT enabled FROM user_mfa WHERE user_id = ? LIMIT 1;");
    defer stmt.finalize();
    try stmt.bindInt64(1, user_id);
    if ((try stmt.step()) != .row) return false;
    return stmt.columnInt64(0) != 0;
}

pub fn createMfaChallenge(
    allocator: std.mem.Allocator,
    io: std.Io,
    pool: *z_server_db.Pool,
    pepper: *const [32]u8,
    user_id: i64,
    unix_time: i64,
) ![]u8 {
    var raw: [24]u8 = undefined;
    io.random(&raw);
    defer std.crypto.secureZero(u8, &raw);
    var b64: [32]u8 = undefined;
    _ = std.base64.url_safe_no_pad.Encoder.encode(&b64, &raw);

    const token = try std.fmt.allocPrint(allocator, "zs_mfa_{s}", .{b64});
    errdefer allocator.free(token);
    const tok_hash = session.hashSessionId(token, pepper);

    var lease = try pool.acquire();
    defer lease.release();
    var stmt = try lease.conn.prepare(
        "INSERT INTO mfa_challenges (token_hash, user_id, expires_at, attempts, used, created_at) VALUES (?, ?, ?, 0, 0, ?);",
    );
    defer stmt.finalize();
    try stmt.bindText(1, &tok_hash);
    try stmt.bindInt64(2, user_id);
    try stmt.bindInt64(3, unix_time + 300);
    try stmt.bindInt64(4, unix_time);
    _ = try stmt.step();

    return token;
}

pub fn verifyMfaChallenge(
    allocator: std.mem.Allocator,
    pool: *z_server_db.Pool,
    pepper: *const [32]u8,
    mfa_token: []const u8,
    code: []const u8,
    unix_time: i64,
) !?i64 {
    if (!std.mem.startsWith(u8, mfa_token, "zs_mfa_")) return null;
    const tok_hash = session.hashSessionId(mfa_token, pepper);

    var lease = try pool.acquire();
    defer lease.release();

    var stmt = try lease.conn.prepare(
        "SELECT user_id, expires_at, attempts, used FROM mfa_challenges WHERE token_hash = ? LIMIT 1;",
    );
    defer stmt.finalize();
    try stmt.bindText(1, &tok_hash);
    if ((try stmt.step()) != .row) return null;

    const user_id = stmt.columnInt64(0);
    const expires_at = stmt.columnInt64(1);
    const attempts = stmt.columnInt64(2);
    const used = stmt.columnInt64(3) != 0;

    if (used or unix_time >= expires_at or attempts >= 5) return null;

    if (try verifyUserTotpOrRecovery(&lease.conn, allocator, pepper, user_id, code, unix_time)) {
        var upd = try lease.conn.prepare("UPDATE mfa_challenges SET used = 1 WHERE token_hash = ?;");
        defer upd.finalize();
        try upd.bindText(1, &tok_hash);
        _ = try upd.step();
        return user_id;
    } else {
        var upd = try lease.conn.prepare("UPDATE mfa_challenges SET attempts = attempts + 1 WHERE token_hash = ?;");
        defer upd.finalize();
        try upd.bindText(1, &tok_hash);
        _ = try upd.step();
        return null;
    }
}

pub fn disableMfa(pool: *z_server_db.Pool, user_id: i64) !void {
    var lease = try pool.acquire();
    defer lease.release();
    var stmt = try lease.conn.prepare("DELETE FROM user_mfa WHERE user_id = ?;");
    defer stmt.finalize();
    try stmt.bindInt64(1, user_id);
    _ = try stmt.step();
}

pub fn verifyUserTotpOrRecovery(
    conn: *const z_server_db.Conn,
    allocator: std.mem.Allocator,
    pepper: *const [32]u8,
    user_id: i64,
    code: []const u8,
    unix_time: i64,
) !bool {
    var stmt = try conn.prepare(
        "SELECT secret_b32, last_totp_step, recovery_hashes FROM user_mfa WHERE user_id = ? AND enabled = 1 LIMIT 1;",
    );
    defer stmt.finalize();
    try stmt.bindInt64(1, user_id);
    if ((try stmt.step()) != .row) return false;

    const secret_b32 = try stmt.copyText(0, allocator);
    defer allocator.free(secret_b32);
    const last_step = stmt.columnInt64(1);
    const recovery_json = try stmt.copyText(2, allocator);
    defer allocator.free(recovery_json);

    // 1. Try 6-digit TOTP
    if (code.len == 6) {
        const secret_bytes = try base32Decode(allocator, secret_b32);
        defer {
            std.crypto.secureZero(u8, secret_bytes);
            allocator.free(secret_bytes);
        }
        if (verifyTotpCode(secret_bytes, code, unix_time, last_step)) |accepted_step| {
            var upd = try conn.prepare("UPDATE user_mfa SET last_totp_step = ? WHERE user_id = ?;");
            defer upd.finalize();
            try upd.bindInt64(1, accepted_step);
            try upd.bindInt64(2, user_id);
            _ = try upd.step();
            return true;
        }
    }

    // 2. Try single-use recovery code
    const parsed = std.json.parseFromSlice([][]const u8, allocator, recovery_json, .{}) catch return false;
    defer parsed.deinit();

    const code_hash = session.hashSessionId(code, pepper);
    var match_idx: ?usize = null;
    for (parsed.value, 0..) |h, i| {
        if (h.len == 64) {
            const h_arr: *const [64]u8 = @ptrCast(h.ptr);
            if (std.crypto.timing_safe.eql([64]u8, h_arr.*, code_hash)) {
                match_idx = i;
                break;
            }
        }
    }
    if (match_idx) |idx| {
        var remaining: std.ArrayListUnmanaged([]const u8) = .empty;
        defer remaining.deinit(allocator);
        for (parsed.value, 0..) |h, i| {
            if (i != idx) try remaining.append(allocator, h);
        }
        const new_json = try std.json.Stringify.valueAlloc(allocator, remaining.items, .{});
        defer allocator.free(new_json);

        var upd = try conn.prepare("UPDATE user_mfa SET recovery_hashes = ? WHERE user_id = ?;");
        defer upd.finalize();
        try upd.bindText(1, new_json);
        try upd.bindInt64(2, user_id);
        _ = try upd.step();
        return true;
    }

    return false;
}
