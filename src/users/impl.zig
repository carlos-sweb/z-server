const std = @import("std");
const z_server_db = @import("z_server_db");
const argon2 = @import("argon2.zig");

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

pub const Options = struct {
    password_config: PasswordConfig = .{},
};

pub const UsersError = error{
    InvalidEmail,
    InvalidPassword,
    EmailAlreadyRegistered,
    UserNotFound,
    Disabled,
    PasswordMismatch,
};

pub const Users = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    pool: *z_server_db.Pool,
    password_config: PasswordConfig,

    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
        pool: *z_server_db.Pool,
        options: Options,
    ) !Users {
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

        return Users{
            .allocator = allocator,
            .io = io,
            .pool = pool,
            .password_config = options.password_config,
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
