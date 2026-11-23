const std = @import("std");
const z_server_db = @import("z_server_db");
const session = @import("session.zig");

pub fn initSchema(pool: *z_server_db.Pool) !void {
    var lease = try pool.acquire();
    defer lease.release();

    try lease.conn.exec(
        \\CREATE TABLE IF NOT EXISTS email_tokens (
        \\    token_hash TEXT PRIMARY KEY,
        \\    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        \\    expires_at INTEGER NOT NULL,
        \\    used INTEGER NOT NULL DEFAULT 0,
        \\    created_at INTEGER NOT NULL DEFAULT (unixepoch())
        \\);
    );
    try lease.conn.exec("CREATE INDEX IF NOT EXISTS idx_email_tokens_exp ON email_tokens(expires_at);");
}

pub fn issueMagicToken(
    allocator: std.mem.Allocator,
    io: std.Io,
    pool: *z_server_db.Pool,
    pepper: *const [32]u8,
    user_id: i64,
    ttl_s: u32,
    unix_time: i64,
) ![]u8 {
    var raw: [32]u8 = undefined;
    io.random(&raw);
    defer std.crypto.secureZero(u8, &raw);
    var b64: [43]u8 = undefined;
    _ = std.base64.url_safe_no_pad.Encoder.encode(&b64, &raw);

    const token = try std.fmt.allocPrint(allocator, "zs_ml_{s}", .{b64});
    errdefer allocator.free(token);
    const tok_hash = session.hashSessionId(token, pepper);

    var lease = try pool.acquire();
    defer lease.release();
    var stmt = try lease.conn.prepare(
        "INSERT INTO email_tokens (token_hash, user_id, expires_at, used, created_at) VALUES (?, ?, ?, 0, ?);",
    );
    defer stmt.finalize();
    try stmt.bindText(1, &tok_hash);
    try stmt.bindInt64(2, user_id);
    try stmt.bindInt64(3, unix_time + @as(i64, @intCast(ttl_s)));
    try stmt.bindInt64(4, unix_time);
    _ = try stmt.step();

    return token;
}

pub const MagicUser = struct {
    user_id: i64,
    scopes: []u8,
};

pub fn consumeMagicToken(
    allocator: std.mem.Allocator,
    pool: *z_server_db.Pool,
    pepper: *const [32]u8,
    token: []const u8,
    unix_time: i64,
) !?MagicUser {
    if (!std.mem.startsWith(u8, token, "zs_ml_")) return null;
    const tok_hash = session.hashSessionId(token, pepper);

    var lease = try pool.acquire();
    defer lease.release();

    var stmt = try lease.conn.prepare(
        "UPDATE email_tokens SET used = 1 WHERE token_hash = ? AND used = 0 RETURNING user_id, expires_at;",
    );
    defer stmt.finalize();
    try stmt.bindText(1, &tok_hash);
    if ((try stmt.step()) != .row) return null;

    const user_id = stmt.columnInt64(0);
    const expires_at = stmt.columnInt64(1);
    if (unix_time >= expires_at) return null;

    var user_stmt = try lease.conn.prepare("SELECT disabled, scopes FROM users WHERE id = ? LIMIT 1;");
    defer user_stmt.finalize();
    try user_stmt.bindInt64(1, user_id);
    if ((try user_stmt.step()) != .row) return null;
    if (user_stmt.columnInt64(0) != 0) return null;

    // Magic link proves email ownership
    var upd = try lease.conn.prepare("UPDATE users SET email_verified = 1, updated_at = ? WHERE id = ?;");
    defer upd.finalize();
    try upd.bindInt64(1, unix_time);
    try upd.bindInt64(2, user_id);
    _ = try upd.step();

    return MagicUser{
        .user_id = user_id,
        .scopes = try user_stmt.copyText(1, allocator),
    };
}
