const std = @import("std");
const z_server_db = @import("z_server_db");
const session = @import("session.zig");

pub const ProviderConfig = struct {
    name: []const u8,
    issuer: []const u8,
    authorization_endpoint: []const u8,
    token_endpoint: []const u8,
    userinfo_endpoint: ?[]const u8 = null,
    jwks_uri: ?[]const u8 = null,
    client_id: []const u8,
    client_secret: []const u8 = "",
    redirect_uri: []const u8,
    scopes: []const u8 = "openid email profile",
};

pub const DiscoveryDoc = struct {
    issuer: []const u8,
    authorization_endpoint: []const u8,
    token_endpoint: []const u8,
    jwks_uri: ?[]const u8 = null,
    userinfo_endpoint: ?[]const u8 = null,
};

pub const OidcAuthStart = struct {
    authorization_url: []u8,
    state: []u8,
    nonce: []u8,
    code_verifier: []u8,

    pub fn deinit(self: *OidcAuthStart, allocator: std.mem.Allocator) void {
        allocator.free(self.authorization_url);
        allocator.free(self.state);
        allocator.free(self.nonce);
        allocator.free(self.code_verifier);
    }
};

pub const OidcStateRecord = struct {
    provider: []u8,
    nonce: []u8,
    code_verifier: []u8,
    redirect_uri: []u8,

    pub fn deinit(self: *OidcStateRecord, allocator: std.mem.Allocator) void {
        allocator.free(self.provider);
        allocator.free(self.nonce);
        allocator.free(self.code_verifier);
        allocator.free(self.redirect_uri);
    }
};

pub const IdTokenClaims = struct {
    iss: []const u8,
    sub: []const u8,
    aud: []const u8,
    nonce: []const u8,
    email: ?[]const u8 = null,
    email_verified: bool = false,
    exp: i64,
};

pub fn initSchema(pool: *z_server_db.Pool) !void {
    var lease = try pool.acquire();
    defer lease.release();

    try lease.conn.exec(
        \\CREATE TABLE IF NOT EXISTS user_identities (
        \\    id INTEGER PRIMARY KEY AUTOINCREMENT,
        \\    provider TEXT NOT NULL,
        \\    subject TEXT NOT NULL,
        \\    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        \\    email TEXT,
        \\    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
        \\    UNIQUE(provider, subject)
        \\);
    );

    try lease.conn.exec(
        \\CREATE TABLE IF NOT EXISTS oidc_states (
        \\    state_hash TEXT PRIMARY KEY,
        \\    provider TEXT NOT NULL,
        \\    nonce TEXT NOT NULL,
        \\    code_verifier TEXT NOT NULL,
        \\    redirect_uri TEXT NOT NULL,
        \\    expires_at INTEGER NOT NULL,
        \\    used INTEGER NOT NULL DEFAULT 0,
        \\    created_at INTEGER NOT NULL DEFAULT (unixepoch())
        \\);
    );
    try lease.conn.exec("CREATE INDEX IF NOT EXISTS idx_oidc_states_exp ON oidc_states(expires_at);");
}

pub fn parseDiscoveryJson(arena: std.mem.Allocator, json_bytes: []const u8) !DiscoveryDoc {
    const parsed = try std.json.parseFromSliceLeaky(DiscoveryDoc, arena, json_bytes, .{
        .ignore_unknown_fields = true,
    });
    return parsed;
}

pub fn beginLogin(
    allocator: std.mem.Allocator,
    io: std.Io,
    pool: *z_server_db.Pool,
    pepper: *const [32]u8,
    provider: ProviderConfig,
    unix_time: i64,
) !OidcAuthStart {
    var r1: [24]u8 = undefined;
    var r2: [24]u8 = undefined;
    var r3: [32]u8 = undefined;
    io.random(&r1);
    io.random(&r2);
    io.random(&r3);
    defer std.crypto.secureZero(u8, &r1);
    defer std.crypto.secureZero(u8, &r2);
    defer std.crypto.secureZero(u8, &r3);

    var state_buf: [32]u8 = undefined;
    var nonce_buf: [32]u8 = undefined;
    var verifier_buf: [43]u8 = undefined;
    _ = std.base64.url_safe_no_pad.Encoder.encode(&state_buf, &r1);
    _ = std.base64.url_safe_no_pad.Encoder.encode(&nonce_buf, &r2);
    _ = std.base64.url_safe_no_pad.Encoder.encode(&verifier_buf, &r3);

    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&verifier_buf, &digest, .{});
    var challenge_buf: [43]u8 = undefined;
    _ = std.base64.url_safe_no_pad.Encoder.encode(&challenge_buf, &digest);

    const state = try allocator.dupe(u8, &state_buf);
    errdefer allocator.free(state);
    const nonce = try allocator.dupe(u8, &nonce_buf);
    errdefer allocator.free(nonce);
    const verifier = try allocator.dupe(u8, &verifier_buf);
    errdefer allocator.free(verifier);

    const state_hash = session.hashSessionId(state, pepper);

    var lease = try pool.acquire();
    defer lease.release();
    var stmt = try lease.conn.prepare(
        \\INSERT INTO oidc_states (state_hash, provider, nonce, code_verifier, redirect_uri, expires_at, used, created_at)
        \\VALUES (?, ?, ?, ?, ?, ?, 0, ?);
    );
    defer stmt.finalize();
    try stmt.bindText(1, &state_hash);
    try stmt.bindText(2, provider.name);
    try stmt.bindText(3, nonce);
    try stmt.bindText(4, verifier);
    try stmt.bindText(5, provider.redirect_uri);
    try stmt.bindInt64(6, unix_time + 300);
    try stmt.bindInt64(7, unix_time);
    _ = try stmt.step();

    const sep: u8 = if (std.mem.indexOfScalar(u8, provider.authorization_endpoint, '?') != null) '&' else '?';
    const url = try std.fmt.allocPrint(
        allocator,
        "{s}{c}response_type=code&client_id={s}&redirect_uri={s}&scope={s}&state={s}&nonce={s}&code_challenge={s}&code_challenge_method=S256",
        .{
            provider.authorization_endpoint,
            sep,
            provider.client_id,
            provider.redirect_uri,
            provider.scopes,
            state,
            nonce,
            challenge_buf,
        },
    );

    return .{
        .authorization_url = url,
        .state = state,
        .nonce = nonce,
        .code_verifier = verifier,
    };
}

pub fn consumeState(
    allocator: std.mem.Allocator,
    pool: *z_server_db.Pool,
    pepper: *const [32]u8,
    provider_name: []const u8,
    state: []const u8,
    unix_time: i64,
) !?OidcStateRecord {
    const state_hash = session.hashSessionId(state, pepper);
    var lease = try pool.acquire();
    defer lease.release();

    var stmt = try lease.conn.prepare(
        "UPDATE oidc_states SET used = 1 WHERE state_hash = ? AND provider = ? AND used = 0 RETURNING provider, nonce, code_verifier, redirect_uri, expires_at;",
    );
    defer stmt.finalize();
    try stmt.bindText(1, &state_hash);
    try stmt.bindText(2, provider_name);
    if ((try stmt.step()) != .row) return null;

    const expires_at = stmt.columnInt64(4);
    if (unix_time >= expires_at) return null;

    const prov = try stmt.copyText(0, allocator);
    errdefer allocator.free(prov);
    const nonce = try stmt.copyText(1, allocator);
    errdefer allocator.free(nonce);
    const verifier = try stmt.copyText(2, allocator);
    errdefer allocator.free(verifier);
    const redir = try stmt.copyText(3, allocator);

    return .{
        .provider = prov,
        .nonce = nonce,
        .code_verifier = verifier,
        .redirect_uri = redir,
    };
}

pub fn validateIdTokenClaims(
    arena: std.mem.Allocator,
    id_token: []const u8,
    expected_issuer: []const u8,
    expected_aud: []const u8,
    expected_nonce: []const u8,
    unix_time: i64,
) !IdTokenClaims {
    const dot1 = std.mem.indexOfScalar(u8, id_token, '.') orelse return error.InvalidIdToken;
    const rest = id_token[dot1 + 1 ..];
    const dot2 = std.mem.indexOfScalar(u8, rest, '.') orelse return error.InvalidIdToken;
    const payload_b64 = rest[0..dot2];

    const dec = std.base64.url_safe_no_pad.Decoder;
    const plen = dec.calcSizeForSlice(payload_b64) catch return error.InvalidIdToken;
    const pjson = try arena.alloc(u8, plen);
    dec.decode(pjson, payload_b64) catch return error.InvalidIdToken;

    const RawIdClaims = struct {
        iss: ?[]const u8 = null,
        sub: ?[]const u8 = null,
        aud: ?[]const u8 = null,
        nonce: ?[]const u8 = null,
        email: ?[]const u8 = null,
        email_verified: ?bool = null,
        exp: ?i64 = null,
    };
    const parsed = std.json.parseFromSliceLeaky(RawIdClaims, arena, pjson, .{ .ignore_unknown_fields = true });
    const c = parsed catch return error.InvalidIdToken;

    const iss = c.iss orelse return error.InvalidIdToken;
    const sub = c.sub orelse return error.InvalidIdToken;
    const aud = c.aud orelse return error.InvalidIdToken;
    const nonce = c.nonce orelse return error.InvalidIdToken;
    const exp = c.exp orelse return error.InvalidIdToken;

    if (!std.mem.eql(u8, iss, expected_issuer)) return error.InvalidIdTokenIssuer;
    if (!std.mem.eql(u8, aud, expected_aud)) return error.InvalidIdTokenAudience;
    if (!std.mem.eql(u8, nonce, expected_nonce)) return error.InvalidIdTokenNonce;
    if (exp <= unix_time - 60) return error.IdTokenExpired;

    return .{
        .iss = iss,
        .sub = sub,
        .aud = aud,
        .nonce = nonce,
        .email = c.email,
        .email_verified = c.email_verified orelse false,
        .exp = exp,
    };
}

pub fn linkOrCreateUser(
    allocator: std.mem.Allocator,
    pool: *z_server_db.Pool,
    provider: []const u8,
    subject: []const u8,
    email: ?[]const u8,
    email_verified: bool,
    default_scopes: []const u8,
) !struct { user_id: i64, scopes: []u8 } {
    var lease = try pool.acquire();
    defer lease.release();

    // 1. Existing federated identity
    {
        var stmt = try lease.conn.prepare(
            \\SELECT u.id, u.disabled, u.scopes FROM user_identities ui
            \\JOIN users u ON ui.user_id = u.id
            \\WHERE ui.provider = ? AND ui.subject = ? LIMIT 1;
        );
        defer stmt.finalize();
        try stmt.bindText(1, provider);
        try stmt.bindText(2, subject);
        if ((try stmt.step()) == .row) {
            if (stmt.columnInt64(1) != 0) return error.AccountDisabled;
            return .{
                .user_id = stmt.columnInt64(0),
                .scopes = try stmt.copyText(2, allocator),
            };
        }
    }

    // 2. Link by verified email if present
    var user_id: ?i64 = null;
    var scopes_out: ?[]u8 = null;
    if (email) |em| {
        if (email_verified) {
            var estmt = try lease.conn.prepare("SELECT id, disabled, scopes FROM users WHERE email = ? LIMIT 1;");
            defer estmt.finalize();
            try estmt.bindText(1, em);
            if ((try estmt.step()) == .row) {
                if (estmt.columnInt64(1) != 0) return error.AccountDisabled;
                user_id = estmt.columnInt64(0);
                scopes_out = try estmt.copyText(2, allocator);
            }
        }
    }

    // 3. Create new user if not linked
    if (user_id == null) {
        const user_email = if (email) |em| em else try std.fmt.allocPrint(allocator, "{s}_{s}@oidc.local", .{ provider, subject });
        defer if (email == null) allocator.free(user_email);

        var ins = try lease.conn.prepare(
            "INSERT INTO users (email, password_hash, email_verified, scopes) VALUES (?, '!oidc!', ?, ?);",
        );
        defer ins.finalize();
        try ins.bindText(1, user_email);
        try ins.bindInt64(2, if (email_verified) 1 else 0);
        try ins.bindText(3, default_scopes);
        _ = try ins.step();
        user_id = lease.conn.lastInsertRowid();
        scopes_out = try allocator.dupe(u8, default_scopes);
    }

    var link_stmt = try lease.conn.prepare(
        "INSERT INTO user_identities (provider, subject, user_id, email) VALUES (?, ?, ?, ?);",
    );
    defer link_stmt.finalize();
    try link_stmt.bindText(1, provider);
    try link_stmt.bindText(2, subject);
    try link_stmt.bindInt64(3, user_id.?);
    if (email) |em| try link_stmt.bindText(4, em) else try link_stmt.bindNull(4);
    _ = try link_stmt.step();

    return .{ .user_id = user_id.?, .scopes = scopes_out.? };
}
