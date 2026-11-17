const std = @import("std");
const z_server_users = @import("z_server_users");
const z_server_db = @import("z_server_db");

const Pool = z_server_db.Pool;
const Users = z_server_users.Users;

const TEST_SESSION_PEPPER: []const u8 = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

const TEST_PASSWORD_CONFIG = z_server_users.PasswordConfig{
    .memory_kib = 1024, // fast for testing
    .iterations = 1,
    .parallelism = 1,
    .min_length = 12,
    .max_length = 128,
};

fn uniqueDbPath(allocator: std.mem.Allocator) ![:0]u8 {
    var n: u64 = undefined;
    std.testing.io.random(std.mem.asBytes(&n));
    return std.fmt.allocPrintSentinel(allocator, "/tmp/z-server-users-test-{d}.db", .{n}, 0);
}

fn cleanupDb(allocator: std.mem.Allocator, path: [:0]u8) void {
    const io = std.testing.io;
    std.Io.Dir.deleteFileAbsolute(io, path) catch {};
    const wal = std.fmt.allocPrintSentinel(allocator, "{s}-wal", .{path}, 0) catch {
        allocator.free(path);
        return;
    };
    defer allocator.free(wal);
    std.Io.Dir.deleteFileAbsolute(io, wal) catch {};
    const shm = std.fmt.allocPrintSentinel(allocator, "{s}-shm", .{path}, 0) catch {
        allocator.free(path);
        return;
    };
    defer allocator.free(shm);
    std.Io.Dir.deleteFileAbsolute(io, shm) catch {};
    allocator.free(path);
}

test "1. hash + verify roundtrip OK" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const password = "securePassword123";

    // Test with OWASP standard parameters (19 MiB, t=2, p=1)
    const hash = try z_server_users.argon2.hashPassword(allocator, io, password, .{
        .memory_kib = 19456,
        .iterations = 2,
        .parallelism = 1,
    });
    defer allocator.free(hash);

    try std.testing.expect(std.mem.startsWith(u8, hash, "$argon2id$"));
    const valid = try z_server_users.argon2.verifyPassword(allocator, io, hash, password);
    try std.testing.expect(valid);
}

test "2. verify con password incorrecto -> false" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const hash = try z_server_users.argon2.hashPassword(allocator, io, "correctPassword123", TEST_PASSWORD_CONFIG);
    defer allocator.free(hash);

    const valid = try z_server_users.argon2.verifyPassword(allocator, io, hash, "wrongPassword456");
    try std.testing.expect(!valid);
}

test "3. dos hashes de la misma password son distintos (salts)" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const password = "securePassword123";
    const hash1 = try z_server_users.argon2.hashPassword(allocator, io, password, TEST_PASSWORD_CONFIG);
    defer allocator.free(hash1);
    const hash2 = try z_server_users.argon2.hashPassword(allocator, io, password, TEST_PASSWORD_CONFIG);
    defer allocator.free(hash2);

    try std.testing.expect(!std.mem.eql(u8, hash1, hash2));
}

test "4. PHC format invalido -> error" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const invalid_hash = "not_a_valid_phc_format";
    const res = z_server_users.argon2.verifyPassword(allocator, io, invalid_hash, "securePassword123");
    try std.testing.expectError(error.InvalidEncoding, res);
}

test "5. register OK -> user_id, email normalizado" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const path = try uniqueDbPath(allocator);
    defer cleanupDb(allocator, path);

    var pool = try Pool.init(allocator, io, .{ .path = path, .pool_size = 2 });
    defer pool.deinit();

    var users = try Users.init(allocator, io, &pool, .{
        .password_config = TEST_PASSWORD_CONFIG,
        .session_pepper = TEST_SESSION_PEPPER,
    });
    defer users.deinit();

    var user = try users.register("  alice@example.com  ", "securePassword123");
    defer user.deinit(allocator);

    try std.testing.expect(user.id >= 1);
    try std.testing.expectEqualStrings("alice@example.com", user.email);
    try std.testing.expect(!user.disabled);
    try std.testing.expect(!user.email_verified);

    const valid = try users.verifyPassword(&user, "securePassword123");
    try std.testing.expect(valid);

    const found = try users.findByEmail("ALICE@EXAMPLE.COM");
    try std.testing.expect(found != null);
    var found_user = found.?;
    defer found_user.deinit(allocator);
    try std.testing.expectEqual(user.id, found_user.id);
    try std.testing.expectEqualStrings("alice@example.com", found_user.email);
}

test "6. register duplicate email -> EmailAlreadyRegistered" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const path = try uniqueDbPath(allocator);
    defer cleanupDb(allocator, path);

    var pool = try Pool.init(allocator, io, .{ .path = path, .pool_size = 2 });
    defer pool.deinit();

    var users = try Users.init(allocator, io, &pool, .{
        .password_config = TEST_PASSWORD_CONFIG,
        .session_pepper = TEST_SESSION_PEPPER,
    });
    defer users.deinit();

    var user1 = try users.register("bob@example.com", "securePassword123");
    defer user1.deinit(allocator);

    const dup = users.register("bob@example.com", "otherPassword456");
    try std.testing.expectError(error.EmailAlreadyRegistered, dup);
}

test "7. register email con mayusculas -> normalizado a minusculas" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const path = try uniqueDbPath(allocator);
    defer cleanupDb(allocator, path);

    var pool = try Pool.init(allocator, io, .{ .path = path, .pool_size = 2 });
    defer pool.deinit();

    var users = try Users.init(allocator, io, &pool, .{
        .password_config = TEST_PASSWORD_CONFIG,
        .session_pepper = TEST_SESSION_PEPPER,
    });
    defer users.deinit();

    var user = try users.register("Charlie@Example.COM", "securePassword123");
    defer user.deinit(allocator);

    try std.testing.expectEqualStrings("charlie@example.com", user.email);

    const dup = users.register("charlie@example.com", "anotherPassword789");
    try std.testing.expectError(error.EmailAlreadyRegistered, dup);
}

test "8. register email invalido -> InvalidEmail" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const path = try uniqueDbPath(allocator);
    defer cleanupDb(allocator, path);

    var pool = try Pool.init(allocator, io, .{ .path = path, .pool_size = 2 });
    defer pool.deinit();

    var users = try Users.init(allocator, io, &pool, .{
        .password_config = TEST_PASSWORD_CONFIG,
        .session_pepper = TEST_SESSION_PEPPER,
    });
    defer users.deinit();

    try std.testing.expectError(error.InvalidEmail, users.register("invalid-email", "securePassword123"));
    try std.testing.expectError(error.InvalidEmail, users.register("@example.com", "securePassword123"));
    try std.testing.expectError(error.InvalidEmail, users.register("user@", "securePassword123"));
    try std.testing.expectError(error.InvalidEmail, users.register("user@domain", "securePassword123"));
}

test "9. register password corta -> InvalidPassword" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const path = try uniqueDbPath(allocator);
    defer cleanupDb(allocator, path);

    var pool = try Pool.init(allocator, io, .{ .path = path, .pool_size = 2 });
    defer pool.deinit();

    var users = try Users.init(allocator, io, &pool, .{
        .password_config = TEST_PASSWORD_CONFIG,
        .session_pepper = TEST_SESSION_PEPPER,
    });
    defer users.deinit();

    try std.testing.expectError(error.InvalidPassword, users.register("dave@example.com", "shortPass11"));
}

test "10. register password larga (>128) -> InvalidPassword" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const path = try uniqueDbPath(allocator);
    defer cleanupDb(allocator, path);

    var pool = try Pool.init(allocator, io, .{ .path = path, .pool_size = 2 });
    defer pool.deinit();

    var users = try Users.init(allocator, io, &pool, .{
        .password_config = TEST_PASSWORD_CONFIG,
        .session_pepper = TEST_SESSION_PEPPER,
    });
    defer users.deinit();

    const long_pass: [129]u8 = @splat('A');
    try std.testing.expectError(error.InvalidPassword, users.register("eve@example.com", &long_pass));
}

test "11. generateSessionId returns 51+ chars, zs_sess_ prefix" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const id = try z_server_users.generateSessionId(allocator, io);
    defer allocator.free(id);

    try std.testing.expect(id.len >= 51);
    try std.testing.expect(std.mem.startsWith(u8, id, "zs_sess_"));
}

test "12. hashSessionId is deterministic per pepper" {
    const pepper: [32]u8 = @splat(0xaa);
    const id = "zs_sess_abcdef123456";
    const h1 = z_server_users.hashSessionId(id, &pepper);
    const h2 = z_server_users.hashSessionId(id, &pepper);

    try std.testing.expectEqualStrings(&h1, &h2);
}

test "13. hashSessionId differs per pepper" {
    const pepper1: [32]u8 = @splat(0x11);
    const pepper2: [32]u8 = @splat(0x22);
    const id = "zs_sess_abcdef123456";
    const h1 = z_server_users.hashSessionId(id, &pepper1);
    const h2 = z_server_users.hashSessionId(id, &pepper2);

    try std.testing.expect(!std.mem.eql(u8, &h1, &h2));
}

test "14. login valid credentials returns session" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const path = try uniqueDbPath(allocator);
    defer cleanupDb(allocator, path);

    var pool = try Pool.init(allocator, io, .{ .path = path, .pool_size = 2 });
    defer pool.deinit();

    var users = try Users.init(allocator, io, &pool, .{
        .password_config = TEST_PASSWORD_CONFIG,
        .session_pepper = TEST_SESSION_PEPPER,
    });
    defer users.deinit();

    var user = try users.register("alice@example.com", "securePassword123");
    defer user.deinit(allocator);

    var sess = try users.login("alice@example.com", "securePassword123", "127.0.0.1", "curl/8.0.0");
    defer sess.deinit(allocator);

    try std.testing.expect(sess.id >= 1);
    try std.testing.expect(sess.user_id == user.id);
    try std.testing.expect(sess.session_id.len >= 51);
    try std.testing.expect(std.mem.startsWith(u8, sess.session_id, "zs_sess_"));
    try std.testing.expect(sess.expires_at > sess.created_at);
}

test "15. login invalid email -> InvalidCredentials" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const path = try uniqueDbPath(allocator);
    defer cleanupDb(allocator, path);

    var pool = try Pool.init(allocator, io, .{ .path = path, .pool_size = 2 });
    defer pool.deinit();

    var users = try Users.init(allocator, io, &pool, .{
        .password_config = TEST_PASSWORD_CONFIG,
        .session_pepper = TEST_SESSION_PEPPER,
    });
    defer users.deinit();

    const res = users.login("nonexistent@example.com", "securePassword123", null, null);
    try std.testing.expectError(error.InvalidCredentials, res);
}

test "16. login invalid password -> InvalidCredentials" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const path = try uniqueDbPath(allocator);
    defer cleanupDb(allocator, path);

    var pool = try Pool.init(allocator, io, .{ .path = path, .pool_size = 2 });
    defer pool.deinit();

    var users = try Users.init(allocator, io, &pool, .{
        .password_config = TEST_PASSWORD_CONFIG,
        .session_pepper = TEST_SESSION_PEPPER,
    });
    defer users.deinit();

    var user = try users.register("bob@example.com", "securePassword123");
    defer user.deinit(allocator);

    const res = users.login("bob@example.com", "wrongPassword456", null, null);
    try std.testing.expectError(error.InvalidCredentials, res);
}

test "17. login disabled user -> AccountDisabled" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const path = try uniqueDbPath(allocator);
    defer cleanupDb(allocator, path);

    var pool = try Pool.init(allocator, io, .{ .path = path, .pool_size = 2 });
    defer pool.deinit();

    var users = try Users.init(allocator, io, &pool, .{
        .password_config = TEST_PASSWORD_CONFIG,
        .session_pepper = TEST_SESSION_PEPPER,
    });
    defer users.deinit();

    var user = try users.register("disabled@example.com", "securePassword123");
    defer user.deinit(allocator);

    {
        var lease = try pool.acquire();
        defer lease.release();
        try lease.conn.exec("UPDATE users SET disabled = 1 WHERE email = 'disabled@example.com';");
    }

    const res = users.login("disabled@example.com", "securePassword123", null, null);
    try std.testing.expectError(error.AccountDisabled, res);
}

test "18. logout revokes session" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const path = try uniqueDbPath(allocator);
    defer cleanupDb(allocator, path);

    var pool = try Pool.init(allocator, io, .{ .path = path, .pool_size = 2 });
    defer pool.deinit();

    var users = try Users.init(allocator, io, &pool, .{
        .password_config = TEST_PASSWORD_CONFIG,
        .session_pepper = TEST_SESSION_PEPPER,
    });
    defer users.deinit();

    var user = try users.register("alice@example.com", "securePassword123");
    defer user.deinit(allocator);

    var sess = try users.login("alice@example.com", "securePassword123", null, null);
    defer sess.deinit(allocator);

    try users.logout(sess.session_id);

    // Logout already revoked session -> InvalidSession
    try std.testing.expectError(error.InvalidSession, users.logout(sess.session_id));

    // Logout non-existent session -> InvalidSession
    try std.testing.expectError(error.InvalidSession, users.logout("zs_sess_nonexistent_token_12345"));
}

test "19. validateSession returns context for valid session" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const path = try uniqueDbPath(allocator);
    defer cleanupDb(allocator, path);

    var pool = try Pool.init(allocator, io, .{ .path = path, .pool_size = 2 });
    defer pool.deinit();

    var users = try Users.init(allocator, io, &pool, .{
        .password_config = TEST_PASSWORD_CONFIG,
        .session_pepper = TEST_SESSION_PEPPER,
    });
    defer users.deinit();

    var user = try users.register("alice@example.com", "securePassword123");
    defer user.deinit(allocator);

    var sess = try users.login("alice@example.com", "securePassword123", null, null);
    defer sess.deinit(allocator);

    const ctx = try users.validateSession(sess.session_id);
    try std.testing.expect(ctx != null);
    var c = ctx.?;
    defer c.deinit(allocator);

    try std.testing.expectEqual(user.id, c.user_id);
    try std.testing.expectEqualStrings("alice@example.com", c.email);
    try std.testing.expect(c.created_at == user.created_at);
}

test "20. validateSession returns null for revoked" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const path = try uniqueDbPath(allocator);
    defer cleanupDb(allocator, path);

    var pool = try Pool.init(allocator, io, .{ .path = path, .pool_size = 2 });
    defer pool.deinit();

    var users = try Users.init(allocator, io, &pool, .{
        .password_config = TEST_PASSWORD_CONFIG,
        .session_pepper = TEST_SESSION_PEPPER,
    });
    defer users.deinit();

    var user = try users.register("alice@example.com", "securePassword123");
    defer user.deinit(allocator);

    var sess = try users.login("alice@example.com", "securePassword123", null, null);
    defer sess.deinit(allocator);

    try users.logout(sess.session_id);

    const ctx = try users.validateSession(sess.session_id);
    try std.testing.expect(ctx == null);
}

test "21. validateSession returns null for expired" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const path = try uniqueDbPath(allocator);
    defer cleanupDb(allocator, path);

    var pool = try Pool.init(allocator, io, .{ .path = path, .pool_size = 2 });
    defer pool.deinit();

    var users = try Users.init(allocator, io, &pool, .{
        .password_config = TEST_PASSWORD_CONFIG,
        .session_pepper = TEST_SESSION_PEPPER,
        .session_ttl_s = 1,
    });
    defer users.deinit();

    var user = try users.register("alice@example.com", "securePassword123");
    defer user.deinit(allocator);

    var sess = try users.login("alice@example.com", "securePassword123", null, null);
    defer sess.deinit(allocator);

    {
        var lease = try pool.acquire();
        defer lease.release();
        try lease.conn.exec("UPDATE sessions SET expires_at = 1;");
    }

    const ctx = try users.validateSession(sess.session_id);
    try std.testing.expect(ctx == null);
}

test "22. session fixation: login twice gives different session_id" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const path = try uniqueDbPath(allocator);
    defer cleanupDb(allocator, path);

    var pool = try Pool.init(allocator, io, .{ .path = path, .pool_size = 2 });
    defer pool.deinit();

    var users = try Users.init(allocator, io, &pool, .{
        .password_config = TEST_PASSWORD_CONFIG,
        .session_pepper = TEST_SESSION_PEPPER,
    });
    defer users.deinit();

    var user = try users.register("fixation@example.com", "securePassword123");
    defer user.deinit(allocator);

    var sess1 = try users.login("fixation@example.com", "securePassword123", null, null);
    defer sess1.deinit(allocator);

    var sess2 = try users.login("fixation@example.com", "securePassword123", null, null);
    defer sess2.deinit(allocator);

    // C1: New random session ID each login, never reused
    try std.testing.expect(!std.mem.eql(u8, sess1.session_id, sess2.session_id));

    // Both sessions are valid concurrently
    const ctx1 = try users.validateSession(sess1.session_id);
    try std.testing.expect(ctx1 != null);
    var c1 = ctx1.?;
    defer c1.deinit(allocator);
    try std.testing.expectEqual(user.id, c1.user_id);

    const ctx2 = try users.validateSession(sess2.session_id);
    try std.testing.expect(ctx2 != null);
    var c2 = ctx2.?;
    defer c2.deinit(allocator);
    try std.testing.expectEqual(user.id, c2.user_id);
}
