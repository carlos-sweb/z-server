const std = @import("std");
const z_server_db = @import("z_server_db");
const argon2 = @import("argon2.zig");
const session = @import("session.zig");

pub fn getUnixTimestamp() i64 {
    var ts: std.posix.timespec = undefined;
    if (std.os.linux.clock_gettime(std.os.linux.CLOCK.REALTIME, &ts) == 0) {
        return ts.sec;
    }
    return 0;
}

pub const PasswordConfig = argon2.PasswordConfig;

pub const User = struct {
    id: i64,
    email: []const u8,
    email_verified: bool,
    disabled: bool,
    created_at: i64,
    updated_at: i64,

    pub fn deinit(self: *User, allocator: std.mem.Allocator) void {
        allocator.free(self.email);
    }
};

pub const Session = struct {
    id: i64,
    session_id: []const u8,
    user_id: i64,
    expires_at: i64,
    created_at: i64,

    pub fn deinit(self: *Session, allocator: std.mem.Allocator) void {
        allocator.free(self.session_id);
    }
};

pub const SessionContext = struct {
    user_id: i64,
    email: []const u8,
    created_at: i64,

    pub fn deinit(self: *SessionContext, allocator: std.mem.Allocator) void {
        allocator.free(self.email);
    }
};

pub const Options = struct {
    password_config: PasswordConfig = .{},
    session_pepper: ?[]const u8 = null,
    session_ttl_s: u32 = 604800,
};

pub const UsersError = error{
    InvalidEmail,
    InvalidPassword,
    EmailAlreadyRegistered,
    UserNotFound,
    Disabled,
    PasswordMismatch,
    InvalidCredentials,
    AccountDisabled,
    InvalidSession,
    MissingSessionPepper,
    InvalidSessionPepper,
};

pub const Users = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    pool: *z_server_db.Pool,
    password_config: PasswordConfig,
    session_pepper: [32]u8,
    session_ttl_s: u32,

    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
        pool: *z_server_db.Pool,
        options: Options,
    ) !Users {
        const pepper = try session.parseSessionPepper(options.session_pepper);

        var lease = try pool.acquire();
        defer lease.release();

        try lease.conn.exec(
            \\CREATE TABLE IF NOT EXISTS users (
            \\    id INTEGER PRIMARY KEY AUTOINCREMENT,
            \\    email TEXT UNIQUE NOT NULL COLLATE NOCASE,
            \\    password_hash TEXT NOT NULL,
            \\    email_verified INTEGER NOT NULL DEFAULT 0,
            \\    disabled INTEGER NOT NULL DEFAULT 0,
            \\    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
            \\    updated_at INTEGER NOT NULL DEFAULT (unixepoch())
            \\);
        );
        try lease.conn.exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email ON users(email);");

        try lease.conn.exec(
            \\CREATE TABLE IF NOT EXISTS sessions (
            \\    id INTEGER PRIMARY KEY AUTOINCREMENT,
            \\    session_hash TEXT UNIQUE NOT NULL,
            \\    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            \\    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
            \\    expires_at INTEGER NOT NULL,
            \\    last_used_at INTEGER NOT NULL DEFAULT (unixepoch()),
            \\    revoked INTEGER NOT NULL DEFAULT 0,
            \\    ip_address TEXT,
            \\    user_agent TEXT
            \\);
        );
        try lease.conn.exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_sessions_hash ON sessions(session_hash);");
        try lease.conn.exec("CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);");
        try lease.conn.exec("CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);");

        return Users{
            .allocator = allocator,
            .io = io,
            .pool = pool,
            .password_config = options.password_config,
            .session_pepper = pepper,
            .session_ttl_s = options.session_ttl_s,
        };
    }

    pub fn deinit(self: *Users) void {
        self.* = undefined;
    }

    pub fn register(
        self: *Users,
        email: []const u8,
        password: []const u8,
    ) !User {
        const norm_email = try normalizeEmail(self.allocator, email);
        defer self.allocator.free(norm_email);

        try validateEmail(norm_email);
        try validatePassword(password, self.password_config);

        const hash = try argon2.hashPassword(self.allocator, self.io, password, self.password_config);
        defer self.allocator.free(hash);

        var lease = try self.pool.acquire();
        defer lease.release();

        var stmt = try lease.conn.prepare(
            \\INSERT INTO users (email, password_hash) VALUES (?, ?);
        );
        defer stmt.finalize();

        try stmt.bindText(1, norm_email);
        try stmt.bindText(2, hash);

        _ = stmt.step() catch |err| switch (err) {
            error.Constraint => return error.EmailAlreadyRegistered,
            else => return err,
        };

        const user_id = lease.conn.lastInsertRowid();

        var select_stmt = try lease.conn.prepare(
            \\SELECT id, email, email_verified, disabled, created_at, updated_at FROM users WHERE id = ?;
        );
        defer select_stmt.finalize();

        try select_stmt.bindInt64(1, user_id);
        if ((try select_stmt.step()) == .row) {
            return User{
                .id = select_stmt.columnInt64(0),
                .email = try self.allocator.dupe(u8, select_stmt.columnText(1)),
                .email_verified = select_stmt.columnInt64(2) != 0,
                .disabled = select_stmt.columnInt64(3) != 0,
                .created_at = select_stmt.columnInt64(4),
                .updated_at = select_stmt.columnInt64(5),
            };
        }

        return error.UserNotFound;
    }

    pub fn findByEmail(
        self: *Users,
        email: []const u8,
    ) !?User {
        const norm_email = try normalizeEmail(self.allocator, email);
        defer self.allocator.free(norm_email);

        var lease = try self.pool.acquire();
        defer lease.release();

        var stmt = try lease.conn.prepare(
            \\SELECT id, email, email_verified, disabled, created_at, updated_at FROM users WHERE email = ?;
        );
        defer stmt.finalize();

        try stmt.bindText(1, norm_email);
        if ((try stmt.step()) == .row) {
            return User{
                .id = stmt.columnInt64(0),
                .email = try self.allocator.dupe(u8, stmt.columnText(1)),
                .email_verified = stmt.columnInt64(2) != 0,
                .disabled = stmt.columnInt64(3) != 0,
                .created_at = stmt.columnInt64(4),
                .updated_at = stmt.columnInt64(5),
            };
        }

        return null;
    }

    pub fn verifyPassword(
        self: *Users,
        user: *const User,
        password: []const u8,
    ) !bool {
        if (user.disabled) return false;

        var lease = try self.pool.acquire();
        defer lease.release();

        var stmt = try lease.conn.prepare(
            \\SELECT password_hash FROM users WHERE id = ?;
        );
        defer stmt.finalize();

        try stmt.bindInt64(1, user.id);
        if ((try stmt.step()) == .row) {
            const stored_hash = stmt.columnText(0);
            return argon2.verifyPassword(self.allocator, self.io, stored_hash, password);
        }

        return false;
    }

    pub fn login(
        self: *Users,
        email: []const u8,
        password: []const u8,
        ip_address: ?[]const u8,
        user_agent: ?[]const u8,
    ) !Session {
        const norm_email = normalizeEmail(self.allocator, email) catch return error.InvalidCredentials;
        defer self.allocator.free(norm_email);

        validateEmail(norm_email) catch return error.InvalidCredentials;

        var lease = try self.pool.acquire();
        defer lease.release();

        var stmt = try lease.conn.prepare(
            \\SELECT id, password_hash, disabled FROM users WHERE email = ?;
        );
        defer stmt.finalize();

        try stmt.bindText(1, norm_email);
        if ((try stmt.step()) != .row) {
            return error.InvalidCredentials;
        }

        const user_id = stmt.columnInt64(0);
        const stored_hash = stmt.columnText(1);
        const disabled = stmt.columnInt64(2) != 0;

        if (disabled) {
            return error.AccountDisabled;
        }

        const valid = argon2.verifyPassword(self.allocator, self.io, stored_hash, password) catch false;
        if (!valid) {
            return error.InvalidCredentials;
        }

        // C1: Always generate fresh session ID on server
        const session_id = try session.generateSessionId(self.allocator, self.io);
        errdefer self.allocator.free(session_id);

        const sess_hash = session.hashSessionId(session_id, &self.session_pepper);
        const now = getUnixTimestamp();
        const expires_at = now + @as(i64, @intCast(self.session_ttl_s));

        var insert_stmt = try lease.conn.prepare(
            \\INSERT INTO sessions (session_hash, user_id, created_at, expires_at, last_used_at, revoked, ip_address, user_agent)
            \\VALUES (?, ?, ?, ?, ?, 0, ?, ?);
        );
        defer insert_stmt.finalize();

        try insert_stmt.bindText(1, &sess_hash);
        try insert_stmt.bindInt64(2, user_id);
        try insert_stmt.bindInt64(3, now);
        try insert_stmt.bindInt64(4, expires_at);
        try insert_stmt.bindInt64(5, now);
        if (ip_address) |ip| {
            try insert_stmt.bindText(6, ip);
        } else {
            try insert_stmt.bindNull(6);
        }
        if (user_agent) |ua| {
            try insert_stmt.bindText(7, ua);
        } else {
            try insert_stmt.bindNull(7);
        }

        _ = try insert_stmt.step();
        const row_id = lease.conn.lastInsertRowid();

        return Session{
            .id = row_id,
            .session_id = session_id,
            .user_id = user_id,
            .expires_at = expires_at,
            .created_at = now,
        };
    }

    pub fn logout(self: *Users, session_id: []const u8) !void {
        const sess_hash = session.hashSessionId(session_id, &self.session_pepper);

        var lease = try self.pool.acquire();
        defer lease.release();

        var stmt = try lease.conn.prepare(
            \\UPDATE sessions SET revoked = 1 WHERE session_hash = ? AND revoked = 0;
        );
        defer stmt.finalize();

        try stmt.bindText(1, &sess_hash);
        _ = try stmt.step();

        if (lease.conn.changes() == 0) {
            return error.InvalidSession;
        }
    }

    pub fn validateSession(self: *Users, session_id: []const u8) !?SessionContext {
        const sess_hash = session.hashSessionId(session_id, &self.session_pepper);

        var lease = try self.pool.acquire();
        defer lease.release();

        var stmt = try lease.conn.prepare(
            \\SELECT s.id, s.user_id, s.expires_at, s.last_used_at, s.revoked, u.email, u.disabled, u.created_at
            \\FROM sessions s
            \\JOIN users u ON s.user_id = u.id
            \\WHERE s.session_hash = ?;
        );
        defer stmt.finalize();

        try stmt.bindText(1, &sess_hash);
        if ((try stmt.step()) != .row) {
            return null;
        }

        const session_row_id = stmt.columnInt64(0);
        const user_id = stmt.columnInt64(1);
        const expires_at = stmt.columnInt64(2);
        const last_used_at = stmt.columnInt64(3);
        const revoked = stmt.columnInt64(4) != 0;
        const email_slice = stmt.columnText(5);
        const disabled = stmt.columnInt64(6) != 0;
        const user_created_at = stmt.columnInt64(7);

        if (revoked or disabled) {
            return null;
        }

        const now = getUnixTimestamp();
        if (now >= expires_at) {
            return null;
        }

        // C4: Throttle last_used_at update to at most once per 60s
        if (now - last_used_at >= 60) {
            var update_stmt = try lease.conn.prepare(
                \\UPDATE sessions SET last_used_at = ? WHERE id = ?;
            );
            defer update_stmt.finalize();
            try update_stmt.bindInt64(1, now);
            try update_stmt.bindInt64(2, session_row_id);
            _ = try update_stmt.step();
        }

        return SessionContext{
            .user_id = user_id,
            .email = try self.allocator.dupe(u8, email_slice),
            .created_at = user_created_at,
        };
    }
};

pub fn normalizeEmail(allocator: std.mem.Allocator, email: []const u8) ![]u8 {
    const trimmed = std.mem.trim(u8, email, " \t\r\n");
    if (trimmed.len == 0 or trimmed.len > 254) {
        return error.InvalidEmail;
    }
    const result = try allocator.alloc(u8, trimmed.len);
    for (trimmed, 0..) |c, i| {
        result[i] = std.ascii.toLower(c);
    }
    return result;
}

pub fn validateEmail(email: []const u8) !void {
    if (email.len == 0 or email.len > 254) {
        return error.InvalidEmail;
    }
    for (email) |c| {
        if (c <= ' ' or c >= 127) {
            return error.InvalidEmail;
        }
    }
    var at_idx: ?usize = null;
    for (email, 0..) |c, i| {
        if (c == '@') {
            if (at_idx != null) return error.InvalidEmail;
            at_idx = i;
        }
    }
    const at = at_idx orelse return error.InvalidEmail;
    const local = email[0..at];
    const domain = email[at + 1 ..];
    if (local.len == 0 or domain.len == 0) return error.InvalidEmail;

    if (domain[0] == '.' or domain[domain.len - 1] == '.') return error.InvalidEmail;
    var dot_count: usize = 0;
    var last_dot: usize = 0;
    for (domain, 0..) |c, i| {
        if (c == '.') {
            dot_count += 1;
            if (i == last_dot and i > 0) return error.InvalidEmail;
            last_dot = i + 1;
        }
    }
    if (dot_count == 0) return error.InvalidEmail;
}

pub fn validatePassword(password: []const u8, config: PasswordConfig) !void {
    if (password.len < config.min_length or password.len > config.max_length) {
        return error.InvalidPassword;
    }
}
