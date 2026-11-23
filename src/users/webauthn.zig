const std = @import("std");
const z_server_db = @import("z_server_db");
const session = @import("session.zig");

pub const Ed25519 = std.crypto.sign.Ed25519;
pub const EcdsaP256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;

pub const CoseKey = union(enum) {
    es256: [65]u8, // Uncompressed 0x04 || X(32) || Y(32)
    eddsa: [32]u8, // Ed25519 public key
};

pub fn initSchema(pool: *z_server_db.Pool) !void {
    var lease = try pool.acquire();
    defer lease.release();

    try lease.conn.exec(
        \\CREATE TABLE IF NOT EXISTS webauthn_challenges (
        \\    challenge_hash TEXT PRIMARY KEY,
        \\    user_id INTEGER,
        \\    purpose TEXT NOT NULL,
        \\    expires_at INTEGER NOT NULL,
        \\    used INTEGER NOT NULL DEFAULT 0,
        \\    created_at INTEGER NOT NULL DEFAULT (unixepoch())
        \\);
    );

    try lease.conn.exec(
        \\CREATE TABLE IF NOT EXISTS webauthn_credentials (
        \\    credential_id TEXT PRIMARY KEY,
        \\    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        \\    alg TEXT NOT NULL,
        \\    public_key_b64 TEXT NOT NULL,
        \\    sign_count INTEGER NOT NULL DEFAULT 0,
        \\    created_at INTEGER NOT NULL DEFAULT (unixepoch())
        \\);
    );
    try lease.conn.exec("CREATE INDEX IF NOT EXISTS idx_webauthn_user ON webauthn_credentials(user_id);");
}

pub fn createChallenge(
    allocator: std.mem.Allocator,
    io: std.Io,
    pool: *z_server_db.Pool,
    pepper: *const [32]u8,
    user_id: ?i64,
    purpose: []const u8,
    unix_time: i64,
) ![]u8 {
    var raw: [32]u8 = undefined;
    io.random(&raw);
    defer std.crypto.secureZero(u8, &raw);
    var b64: [43]u8 = undefined;
    _ = std.base64.url_safe_no_pad.Encoder.encode(&b64, &raw);

    const challenge = try allocator.dupe(u8, &b64);
    errdefer allocator.free(challenge);
    const ch_hash = session.hashSessionId(challenge, pepper);

    var lease = try pool.acquire();
    defer lease.release();
    var stmt = try lease.conn.prepare(
        "INSERT INTO webauthn_challenges (challenge_hash, user_id, purpose, expires_at, used, created_at) VALUES (?, ?, ?, ?, 0, ?);",
    );
    defer stmt.finalize();
    try stmt.bindText(1, &ch_hash);
    if (user_id) |uid| try stmt.bindInt64(2, uid) else try stmt.bindNull(2);
    try stmt.bindText(3, purpose);
    try stmt.bindInt64(4, unix_time + 120);
    try stmt.bindInt64(5, unix_time);
    _ = try stmt.step();

    return challenge;
}

pub fn consumeChallenge(
    pool: *z_server_db.Pool,
    pepper: *const [32]u8,
    challenge: []const u8,
    purpose: []const u8,
    unix_time: i64,
) !?struct { user_id: ?i64 } {
    const ch_hash = session.hashSessionId(challenge, pepper);
    var lease = try pool.acquire();
    defer lease.release();

    var stmt = try lease.conn.prepare(
        "UPDATE webauthn_challenges SET used = 1 WHERE challenge_hash = ? AND purpose = ? AND used = 0 RETURNING user_id, expires_at;",
    );
    defer stmt.finalize();
    try stmt.bindText(1, &ch_hash);
    try stmt.bindText(2, purpose);
    if ((try stmt.step()) != .row) return null;

    const uid_raw = stmt.columnInt64(0);
    const expires_at = stmt.columnInt64(1);
    if (unix_time >= expires_at) return null;

    return .{ .user_id = if (uid_raw > 0) uid_raw else null };
}

pub fn verifyClientData(
    allocator: std.mem.Allocator,
    client_data_b64: []const u8,
    expected_type: []const u8,
    expected_challenge: []const u8,
    expected_origin: []const u8,
) ![]u8 {
    const dec_len = try std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(client_data_b64);
    const json_bytes = try allocator.alloc(u8, dec_len);
    errdefer allocator.free(json_bytes);
    try std.base64.url_safe_no_pad.Decoder.decode(json_bytes, client_data_b64);

    const ClientData = struct {
        type: []const u8,
        challenge: []const u8,
        origin: []const u8,
    };
    const parsed = try std.json.parseFromSlice(ClientData, allocator, json_bytes, .{ .ignore_unknown_fields = true });
    defer parsed.deinit();

    if (!std.mem.eql(u8, parsed.value.type, expected_type)) return error.InvalidWebAuthnType;
    if (!std.mem.eql(u8, parsed.value.challenge, expected_challenge)) return error.InvalidWebAuthnChallenge;
    if (!std.mem.eql(u8, parsed.value.origin, expected_origin)) return error.InvalidWebAuthnOrigin;

    return json_bytes;
}

pub fn verifyRpIdHashAndFlags(auth_data: []const u8, rp_id: []const u8, require_uv: bool) !u32 {
    if (auth_data.len < 37) return error.InvalidAuthData;
    var expected_rp_hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(rp_id, &expected_rp_hash, .{});
    if (!std.crypto.timing_safe.eql([32]u8, auth_data[0..32].*, expected_rp_hash)) {
        return error.InvalidRpIdHash;
    }
    const flags = auth_data[32];
    if ((flags & 0x01) == 0) return error.UserNotPresent; // UP bit
    if (require_uv and (flags & 0x04) == 0) return error.UserNotVerified; // UV bit
    return std.mem.readInt(u32, auth_data[33..37], .big);
}

/// Minimal CBOR reader for COSE public keys (supports ES256 kty=2/alg=-7 and EdDSA kty=1/alg=-8)
pub fn parseCoseKey(cbor: []const u8) !CoseKey {
    var r = CborReader{ .buf = cbor };
    const map_len = try r.readMapHeader();

    var kty: ?i64 = null;
    var alg: ?i64 = null;
    var x: ?[]const u8 = null;
    var y: ?[]const u8 = null;

    var i: usize = 0;
    while (i < map_len) : (i += 1) {
        const key = try r.readInt();
        switch (key) {
            1 => kty = try r.readInt(),
            3 => alg = try r.readInt(),
            -2 => x = try r.readBytes(),
            -3 => y = try r.readBytes(),
            else => try r.skipValue(),
        }
    }

    if (kty == 2 and alg == -7) {
        const xb = x orelse return error.InvalidCoseKey;
        const yb = y orelse return error.InvalidCoseKey;
        if (xb.len != 32 or yb.len != 32) return error.InvalidCoseKey;
        var pub_sec1: [65]u8 = undefined;
        pub_sec1[0] = 0x04;
        @memcpy(pub_sec1[1..33], xb);
        @memcpy(pub_sec1[33..65], yb);
        return .{ .es256 = pub_sec1 };
    }
    if (kty == 1 and alg == -8) {
        const xb = x orelse return error.InvalidCoseKey;
        if (xb.len != 32) return error.InvalidCoseKey;
        return .{ .eddsa = xb[0..32].* };
    }
    return error.UnsupportedCoseAlg;
}

pub fn registerCredential(
    pool: *z_server_db.Pool,
    user_id: i64,
    credential_id: []const u8,
    cose_key: CoseKey,
    sign_count: u32,
    allocator: std.mem.Allocator,
) !void {
    const alg_str: []const u8 = switch (cose_key) {
        .es256 => "ES256",
        .eddsa => "EdDSA",
    };
    const key_bytes: []const u8 = switch (cose_key) {
        .es256 => |*k| k,
        .eddsa => |*k| k,
    };
    const enc_len = std.base64.url_safe_no_pad.Encoder.calcSize(key_bytes.len);
    const key_b64 = try allocator.alloc(u8, enc_len);
    defer allocator.free(key_b64);
    _ = std.base64.url_safe_no_pad.Encoder.encode(key_b64, key_bytes);

    var lease = try pool.acquire();
    defer lease.release();
    var stmt = try lease.conn.prepare(
        "INSERT INTO webauthn_credentials (credential_id, user_id, alg, public_key_b64, sign_count) VALUES (?, ?, ?, ?, ?);",
    );
    defer stmt.finalize();
    try stmt.bindText(1, credential_id);
    try stmt.bindInt64(2, user_id);
    try stmt.bindText(3, alg_str);
    try stmt.bindText(4, key_b64);
    try stmt.bindInt64(5, @intCast(sign_count));
    _ = try stmt.step();
}

pub fn verifyAssertion(
    allocator: std.mem.Allocator,
    pool: *z_server_db.Pool,
    credential_id: []const u8,
    auth_data: []const u8,
    client_data_json: []const u8,
    signature: []const u8,
    new_sign_count: u32,
) !?struct { user_id: i64, scopes: []u8 } {
    var lease = try pool.acquire();
    defer lease.release();

    var stmt = try lease.conn.prepare(
        \\SELECT c.user_id, c.alg, c.public_key_b64, c.sign_count, u.disabled, u.scopes
        \\FROM webauthn_credentials c
        \\JOIN users u ON c.user_id = u.id
        \\WHERE c.credential_id = ? LIMIT 1;
    );
    defer stmt.finalize();
    try stmt.bindText(1, credential_id);
    if ((try stmt.step()) != .row) return null;

    const user_id = stmt.columnInt64(0);
    const alg = try stmt.copyText(1, allocator);
    defer allocator.free(alg);
    const key_b64 = try stmt.copyText(2, allocator);
    defer allocator.free(key_b64);
    const old_sign_count: u32 = @intCast(@max(0, stmt.columnInt64(3)));
    const disabled = stmt.columnInt64(4) != 0;

    if (disabled) return null;
    if (old_sign_count > 0 and new_sign_count <= old_sign_count) return null;

    var client_hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(client_data_json, &client_hash, .{});

    const signed_msg = try allocator.alloc(u8, auth_data.len + 32);
    defer allocator.free(signed_msg);
    @memcpy(signed_msg[0..auth_data.len], auth_data);
    @memcpy(signed_msg[auth_data.len..], &client_hash);

    if (std.mem.eql(u8, alg, "EdDSA")) {
        if (signature.len != 64) return null;
        var pub_bytes: [32]u8 = undefined;
        try std.base64.url_safe_no_pad.Decoder.decode(&pub_bytes, key_b64);
        const pk = try Ed25519.PublicKey.fromBytes(pub_bytes);
        const sig = Ed25519.Signature.fromBytes(signature[0..64].*);
        sig.verify(signed_msg, pk) catch return null;
    } else if (std.mem.eql(u8, alg, "ES256")) {
        var pub_bytes: [65]u8 = undefined;
        try std.base64.url_safe_no_pad.Decoder.decode(&pub_bytes, key_b64);
        const pk = try EcdsaP256.PublicKey.fromSec1(&pub_bytes);
        const sig = EcdsaP256.Signature.fromDer(signature) catch return null;
        sig.verify(signed_msg, pk) catch return null;
    } else {
        return null;
    }

    const scopes = try stmt.copyText(5, allocator);
    errdefer allocator.free(scopes);

    var upd = try lease.conn.prepare("UPDATE webauthn_credentials SET sign_count = ? WHERE credential_id = ?;");
    defer upd.finalize();
    try upd.bindInt64(1, @intCast(new_sign_count));
    try upd.bindText(2, credential_id);
    _ = try upd.step();

    return .{ .user_id = user_id, .scopes = scopes };
}

const CborReader = struct {
    buf: []const u8,
    pos: usize = 0,

    fn readByte(self: *CborReader) !u8 {
        if (self.pos >= self.buf.len) return error.UnexpectedEof;
        const b = self.buf[self.pos];
        self.pos += 1;
        return b;
    }

    fn readArg(self: *CborReader, info: u8) !u64 {
        if (info < 24) return info;
        if (info == 24) return try self.readByte();
        if (info == 25) {
            if (self.pos + 2 > self.buf.len) return error.UnexpectedEof;
            const v = std.mem.readInt(u16, self.buf[self.pos..][0..2], .big);
            self.pos += 2;
            return v;
        }
        if (info == 26) {
            if (self.pos + 4 > self.buf.len) return error.UnexpectedEof;
            const v = std.mem.readInt(u32, self.buf[self.pos..][0..4], .big);
            self.pos += 4;
            return v;
        }
        return error.UnsupportedCbor;
    }

    fn readMapHeader(self: *CborReader) !usize {
        const b = try self.readByte();
        if ((b >> 5) != 5) return error.InvalidCbor;
        return @intCast(try self.readArg(b & 0x1f));
    }

    fn readInt(self: *CborReader) !i64 {
        const b = try self.readByte();
        const major = b >> 5;
        const arg = try self.readArg(b & 0x1f);
        if (major == 0) return @intCast(arg);
        if (major == 1) return -1 - @as(i64, @intCast(arg));
        return error.InvalidCbor;
    }

    fn readBytes(self: *CborReader) ![]const u8 {
        const b = try self.readByte();
        if ((b >> 5) != 2) return error.InvalidCbor;
        const len: usize = @intCast(try self.readArg(b & 0x1f));
        if (self.pos + len > self.buf.len) return error.UnexpectedEof;
        const slice = self.buf[self.pos .. self.pos + len];
        self.pos += len;
        return slice;
    }

    fn skipValue(self: *CborReader) !void {
        const b = try self.readByte();
        const major = b >> 5;
        const arg: usize = @intCast(try self.readArg(b & 0x1f));
        switch (major) {
            0, 1 => {},
            2, 3 => {
                if (self.pos + arg > self.buf.len) return error.UnexpectedEof;
                self.pos += arg;
            },
            4 => for (0..arg) |_| try self.skipValue(),
            5 => for (0..arg) |_| {
                try self.skipValue();
                try self.skipValue();
            },
            else => return error.UnsupportedCbor,
        }
    }
};
