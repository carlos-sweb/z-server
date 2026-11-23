const std = @import("std");
const z_server_db = @import("z_server_db");

pub fn getUnixTimestamp() i64 {
    var ts: std.posix.timespec = undefined;
    if (std.os.linux.clock_gettime(std.os.linux.CLOCK.REALTIME, &ts) == 0) {
        return ts.sec;
    }
    return 0;
}

pub const OAuthClient = struct {
    client_id: []const u8,
    client_secret_hash: ?[]const u8,
    name: []const u8,
    redirect_uris: []const []const u8,
    allowed_scopes: []const u8,
    is_public: bool,
    is_trusted: bool,
    disabled: bool,

    pub fn isRedirectUriAllowed(self: *const OAuthClient, uri: []const u8) bool {
        for (self.redirect_uris) |allowed| {
            if (std.mem.eql(u8, allowed, uri)) return true;
        }
        return false;
    }

    pub fn verifySecret(self: *const OAuthClient, secret: []const u8, key: *const [32]u8) bool {
        const stored = self.client_secret_hash orelse return false;
        if (stored.len != 64) return false;
        const computed = hashSecret(secret, key);
        const stored_arr: *const [64]u8 = @ptrCast(stored.ptr);
        return std.crypto.timing_safe.eql([64]u8, stored_arr.*, computed);
    }

    pub fn hasScope(self: *const OAuthClient, target: []const u8) bool {
        var it = std.mem.tokenizeAny(u8, self.allowed_scopes, " ,");
        while (it.next()) |s| {
            if (std.mem.eql(u8, s, "*") or std.mem.eql(u8, s, target)) return true;
        }
        return false;
    }

    pub fn validateRequestedScopes(self: *const OAuthClient, req_scope: ?[]const u8) ?[]const u8 {
        const raw = req_scope orelse return self.allowed_scopes;
        const trimmed = std.mem.trim(u8, raw, " \t\r\n");
        if (trimmed.len == 0) return self.allowed_scopes;
        var it = std.mem.tokenizeAny(u8, trimmed, " ,");
        var count: usize = 0;
        while (it.next()) |s| {
            count += 1;
            if (!self.hasScope(s)) return null;
        }
        if (count == 0) return self.allowed_scopes;
        return trimmed;
    }
};

pub const CreateClientOptions = struct {
    name: []const u8,
    redirect_uris: []const []const u8,
    allowed_scopes: []const u8 = "items:read",
    is_public: bool = true,
    is_trusted: bool = false,
};

pub const CreatedClient = struct {
    client_id: []const u8,
    client_secret: ?[]const u8,
};

pub const AuthCodeClaims = struct {
    client_id: []const u8,
    user_id: i64,
    redirect_uri: []const u8,
    scope: []const u8,
    code_challenge: []const u8,
    code_challenge_method: []const u8,
    expires_at: i64,
};

pub const ConsumeResult = union(enum) {
    valid: AuthCodeClaims,
    not_found,
    reused,
    expired,
};

pub fn initSchema(pool: *z_server_db.Pool) !void {
    var lease = try pool.acquire();
    defer lease.release();

    try lease.conn.exec(
        \\CREATE TABLE IF NOT EXISTS oauth_clients (
        \\    client_id TEXT PRIMARY KEY,
        \\    client_secret_hash TEXT,
        \\    name TEXT NOT NULL,
        \\    redirect_uris TEXT NOT NULL,
        \\    allowed_scopes TEXT NOT NULL DEFAULT 'items:read',
        \\    is_public INTEGER NOT NULL DEFAULT 1,
        \\    is_trusted INTEGER NOT NULL DEFAULT 0,
        \\    disabled INTEGER NOT NULL DEFAULT 0,
        \\    created_at INTEGER NOT NULL DEFAULT (unixepoch())
        \\);
    );

    try lease.conn.exec(
        \\CREATE TABLE IF NOT EXISTS oauth_auth_codes (
        \\    code_hash TEXT PRIMARY KEY,
        \\    client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
        \\    user_id INTEGER NOT NULL,
        \\    redirect_uri TEXT NOT NULL,
        \\    scope TEXT NOT NULL,
        \\    code_challenge TEXT NOT NULL,
        \\    code_challenge_method TEXT NOT NULL,
        \\    expires_at INTEGER NOT NULL,
        \\    used INTEGER NOT NULL DEFAULT 0,
        \\    created_at INTEGER NOT NULL DEFAULT (unixepoch())
        \\);
    );
    try lease.conn.exec("CREATE INDEX IF NOT EXISTS idx_oauth_auth_codes_exp ON oauth_auth_codes(expires_at);");
}

pub fn hashSecret(value: []const u8, key: *const [32]u8) [64]u8 {
    var mac: [32]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&mac, value, key);
    return std.fmt.bytesToHex(mac, .lower);
}

pub fn createClient(
    allocator: std.mem.Allocator,
    io: std.Io,
    pool: *z_server_db.Pool,
    key: *const [32]u8,
    opts: CreateClientOptions,
) !CreatedClient {
    if (opts.redirect_uris.len == 0) return error.MissingRedirectUris;

    var id_raw: [16]u8 = undefined;
    io.random(&id_raw);
    var id_b64: [22]u8 = undefined;
    _ = std.base64.url_safe_no_pad.Encoder.encode(&id_b64, &id_raw);
    const client_id = try std.fmt.allocPrint(allocator, "zs_cli_{s}", .{id_b64});
    errdefer allocator.free(client_id);

    var client_secret: ?[]u8 = null;
    var secret_hash_buf: [64]u8 = undefined;
    var has_secret_hash = false;
    errdefer if (client_secret) |s| allocator.free(s);

    if (!opts.is_public) {
        var sec_raw: [32]u8 = undefined;
        io.random(&sec_raw);
        defer std.crypto.secureZero(u8, &sec_raw);
        var sec_b64: [43]u8 = undefined;
        _ = std.base64.url_safe_no_pad.Encoder.encode(&sec_b64, &sec_raw);
        client_secret = try std.fmt.allocPrint(allocator, "zs_sec_{s}", .{sec_b64});
        secret_hash_buf = hashSecret(client_secret.?, key);
        has_secret_hash = true;
    }

    const uris_json = try std.json.Stringify.valueAlloc(allocator, opts.redirect_uris, .{});
    defer allocator.free(uris_json);

    var lease = try pool.acquire();
    defer lease.release();

    var stmt = try lease.conn.prepare(
        \\INSERT INTO oauth_clients (client_id, client_secret_hash, name, redirect_uris, allowed_scopes, is_public, is_trusted)
        \\VALUES (?, ?, ?, ?, ?, ?, ?);
    );
    defer stmt.finalize();

    try stmt.bindText(1, client_id);
    if (has_secret_hash) {
        try stmt.bindText(2, &secret_hash_buf);
    } else {
        try stmt.bindNull(2);
    }
    try stmt.bindText(3, opts.name);
    try stmt.bindText(4, uris_json);
    try stmt.bindText(5, opts.allowed_scopes);
    try stmt.bindInt64(6, if (opts.is_public) 1 else 0);
    try stmt.bindInt64(7, if (opts.is_trusted) 1 else 0);

    _ = try stmt.step();

    return .{
        .client_id = client_id,
        .client_secret = client_secret,
    };
}

pub fn findClient(
    arena: std.mem.Allocator,
    pool: *z_server_db.Pool,
    client_id: []const u8,
) !?OAuthClient {
    var lease = try pool.acquire();
    defer lease.release();

    var stmt = try lease.conn.prepare(
        \\SELECT client_id, client_secret_hash, name, redirect_uris, allowed_scopes, is_public, is_trusted, disabled
        \\FROM oauth_clients WHERE client_id = ? LIMIT 1;
    );
    defer stmt.finalize();
    try stmt.bindText(1, client_id);

    if ((try stmt.step()) != .row) return null;

    const cid = try stmt.copyText(0, arena);
    const sec_raw = stmt.columnText(1);
    const sec_hash: ?[]const u8 = if (sec_raw.len > 0) try arena.dupe(u8, sec_raw) else null;
    const name = try stmt.copyText(2, arena);
    const uris_json = try stmt.copyText(3, arena);
    const scopes = try stmt.copyText(4, arena);
    const is_public = stmt.columnInt64(5) != 0;
    const is_trusted = stmt.columnInt64(6) != 0;
    const disabled = stmt.columnInt64(7) != 0;

    const parsed_uris = try std.json.parseFromSliceLeaky([][]const u8, arena, uris_json, .{});

    return OAuthClient{
        .client_id = cid,
        .client_secret_hash = sec_hash,
        .name = name,
        .redirect_uris = parsed_uris,
        .allowed_scopes = scopes,
        .is_public = is_public,
        .is_trusted = is_trusted,
        .disabled = disabled,
    };
}

pub fn issueCode(
    allocator: std.mem.Allocator,
    io: std.Io,
    pool: *z_server_db.Pool,
    key: *const [32]u8,
    params: struct {
        client_id: []const u8,
        user_id: i64,
        redirect_uri: []const u8,
        scope: []const u8,
        code_challenge: []const u8,
        code_challenge_method: []const u8,
        ttl_s: u32,
    },
) ![]u8 {
    var raw: [32]u8 = undefined;
    io.random(&raw);
    defer std.crypto.secureZero(u8, &raw);

    var b64: [43]u8 = undefined;
    _ = std.base64.url_safe_no_pad.Encoder.encode(&b64, &raw);
    const code = try std.fmt.allocPrint(allocator, "zs_code_{s}", .{b64});
    errdefer allocator.free(code);

    const code_hash = hashSecret(code, key);
    const now = getUnixTimestamp();
    const expires_at = now + @as(i64, @intCast(params.ttl_s));

    var lease = try pool.acquire();
    defer lease.release();

    var stmt = try lease.conn.prepare(
        \\INSERT INTO oauth_auth_codes
        \\  (code_hash, client_id, user_id, redirect_uri, scope, code_challenge, code_challenge_method, expires_at, used, created_at)
        \\VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?);
    );
    defer stmt.finalize();

    try stmt.bindText(1, &code_hash);
    try stmt.bindText(2, params.client_id);
    try stmt.bindInt64(3, params.user_id);
    try stmt.bindText(4, params.redirect_uri);
    try stmt.bindText(5, params.scope);
    try stmt.bindText(6, params.code_challenge);
    try stmt.bindText(7, params.code_challenge_method);
    try stmt.bindInt64(8, expires_at);
    try stmt.bindInt64(9, now);

    _ = try stmt.step();
    return code;
}

pub fn consumeCode(
    arena: std.mem.Allocator,
    pool: *z_server_db.Pool,
    key: *const [32]u8,
    code_plaintext: []const u8,
) !ConsumeResult {
    if (!std.mem.startsWith(u8, code_plaintext, "zs_code_")) return .not_found;

    const code_hash = hashSecret(code_plaintext, key);
    const now = getUnixTimestamp();

    var lease = try pool.acquire();
    defer lease.release();

    var stmt = try lease.conn.prepare(
        \\UPDATE oauth_auth_codes
        \\SET used = 1
        \\WHERE code_hash = ? AND used = 0
        \\RETURNING client_id, user_id, redirect_uri, scope, code_challenge, code_challenge_method, expires_at;
    );
    defer stmt.finalize();
    try stmt.bindText(1, &code_hash);

    if ((try stmt.step()) == .row) {
        const expires_at = stmt.columnInt64(6);
        if (now >= expires_at) {
            return .expired;
        }
        return .{ .valid = .{
            .client_id = try stmt.copyText(0, arena),
            .user_id = stmt.columnInt64(1),
            .redirect_uri = try stmt.copyText(2, arena),
            .scope = try stmt.copyText(3, arena),
            .code_challenge = try stmt.copyText(4, arena),
            .code_challenge_method = try stmt.copyText(5, arena),
            .expires_at = expires_at,
        } };
    }

    var check_stmt = try lease.conn.prepare(
        \\SELECT used FROM oauth_auth_codes WHERE code_hash = ? LIMIT 1;
    );
    defer check_stmt.finalize();
    try check_stmt.bindText(1, &code_hash);
    if ((try check_stmt.step()) == .row) {
        if (check_stmt.columnInt64(0) != 0) return .reused;
    }
    return .not_found;
}
