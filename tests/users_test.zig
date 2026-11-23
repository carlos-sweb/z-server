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

test "csrf: generate and verify bound to session_id" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const pepper: [32]u8 = @splat(0xab);
    const sess_a = "zs_sess_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const sess_b = "zs_sess_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

    const tok = try z_server_users.generateCsrfToken(allocator, io, sess_a, &pepper);
    defer allocator.free(tok);

    try std.testing.expectEqual(@as(usize, z_server_users.csrf.CSRF_TOKEN_LEN), tok.len);
    try std.testing.expect(z_server_users.verifyCsrfToken(tok, tok, sess_a, &pepper));

    // Rejects mismatched session (prevents subdomain cookie tossing)
    try std.testing.expect(!z_server_users.verifyCsrfToken(tok, tok, sess_b, &pepper));

    // Rejects tampered header or cookie
    var bad = try allocator.dupe(u8, tok);
    defer allocator.free(bad);
    bad[0] = if (bad[0] == 'a') 'b' else 'a';
    try std.testing.expect(!z_server_users.verifyCsrfToken(tok, bad, sess_a, &pepper));
    try std.testing.expect(!z_server_users.verifyCsrfToken(bad, bad, sess_a, &pepper));

    // Rejects wrong length / empty
    try std.testing.expect(!z_server_users.verifyCsrfToken("", tok, sess_a, &pepper));
    try std.testing.expect(!z_server_users.verifyCsrfToken(tok, "short", sess_a, &pepper));
}

test "middleware: selectSessionToken prioritizes Bearer over Cookie" {
    const bearer_sess = "zs_sess_1111111111111111111111111111111111111111111";
    const cookie_sess = "zs_sess_2222222222222222222222222222222222222222222";

    const both = z_server_users.selectSessionToken("Bearer " ++ bearer_sess, cookie_sess).?;
    try std.testing.expectEqual(z_server_users.SessionTransport.bearer, both.source);
    try std.testing.expectEqualStrings(bearer_sess, both.token);

    const only_cookie = z_server_users.selectSessionToken(null, "  " ++ cookie_sess ++ "  ").?;
    try std.testing.expectEqual(z_server_users.SessionTransport.cookie, only_cookie.source);
    try std.testing.expectEqualStrings(cookie_sess, only_cookie.token);

    // Non-session tokens are ignored
    try std.testing.expect(z_server_users.selectSessionToken("Bearer zs_live_abc", null) == null);
    try std.testing.expect(z_server_users.selectSessionToken(null, "other_val") == null);
}

const TEST_PEPPER = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

const fast_pw_config: z_server_users.PasswordConfig = .{
    .memory_kib = 32,
    .iterations = 1,
    .parallelism = 1,
    .min_length = 8,
    .max_length = 128,
};

test "case 8: account lockout, email verification, and password reset revokes sessions" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const db_path = try uniqueDbPath(allocator);
    defer cleanupDb(allocator, db_path);

    var pool = try z_server_db.Pool.init(allocator, io, .{ .path = db_path, .pool_size = 2 });
    defer pool.deinit();

    var users = try z_server_users.Users.init(allocator, io, &pool, .{
        .password_config = fast_pw_config,
        .session_pepper = TEST_PEPPER,
        .require_verified_email = true,
        .lockout_max_attempts = 2,
        .lockout_base_seconds = 60,
    });
    defer users.deinit();

    var u = try users.register("verify@example.com", "strongPass123");
    defer u.deinit(allocator);

    // Unverified email blocked when require_verified_email=true
    try std.testing.expectError(error.EmailNotVerified, users.login("verify@example.com", "strongPass123", null, null));

    // Verify email via token
    const vtok = (try users.requestAccountToken("verify@example.com", "verify_email", 3600)).?;
    defer allocator.free(vtok);
    try users.verifyEmailToken(vtok);
    try std.testing.expectError(error.InvalidAccountToken, users.verifyEmailToken(vtok)); // single-use

    // Login succeeds & creates session
    var sess = try users.login("verify@example.com", "strongPass123", null, null);
    defer sess.deinit(allocator);

    // 2 failed logins -> AccountLocked
    try std.testing.expectError(error.InvalidCredentials, users.login("verify@example.com", "wrong1", null, null));
    try std.testing.expectError(error.InvalidCredentials, users.login("verify@example.com", "wrong2", null, null));
    try std.testing.expectError(error.AccountLocked, users.login("verify@example.com", "strongPass123", null, null));

    // Password reset unlocks account AND revokes active sessions
    const rtok = (try users.requestAccountToken("verify@example.com", "reset_password", 900)).?;
    defer allocator.free(rtok);
    try users.resetPasswordWithToken(rtok, "newStrongPass456");

    try std.testing.expect((try users.validateSession(sess.session_id)) == null);

    var sess2 = try users.login("verify@example.com", "newStrongPass456", null, null);
    defer sess2.deinit(allocator);
}

test "case 6: TOTP RFC 6238 vector, setup, replay prevention, and recovery codes" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const totp = z_server_users.totp;

    // RFC 6238 SHA1 test vector (secret = "12345678901234567890", T = 59s -> step 1 -> 287082)
    try std.testing.expectEqual(@as(u32, 287082), totp.computeTotp("12345678901234567890", 1));

    const db_path = try uniqueDbPath(allocator);
    defer cleanupDb(allocator, db_path);
    var pool = try z_server_db.Pool.init(allocator, io, .{ .path = db_path, .pool_size = 2 });
    defer pool.deinit();

    var users = try z_server_users.Users.init(allocator, io, &pool, .{
        .password_config = fast_pw_config,
        .session_pepper = TEST_PEPPER,
    });
    defer users.deinit();

    var u = try users.register("mfa@example.com", "strongPass123");
    defer u.deinit(allocator);

    var setup = try totp.setupTotp(allocator, io, &pool, &users.session_pepper, u.id, "mfa@example.com", "z-server");
    defer setup.deinit(allocator);

    const secret_bytes = try totp.base32Decode(allocator, setup.secret_b32);
    defer allocator.free(secret_bytes);

    const now: i64 = 1_700_000_000;
    const code1 = totp.computeTotp(secret_bytes, @intCast(@divFloor(now, 30)));
    var code1_buf: [6]u8 = undefined;
    _ = try std.fmt.bufPrint(&code1_buf, "{d:0>6}", .{code1});

    try std.testing.expect(try totp.confirmAndEnableTotp(allocator, &pool, u.id, &code1_buf, now));
    try std.testing.expect(try totp.isMfaEnabled(&pool, u.id));

    // Replay of same 30s step rejected
    const chal1 = try totp.createMfaChallenge(allocator, io, &pool, &users.session_pepper, u.id, now);
    defer allocator.free(chal1);
    try std.testing.expect((try totp.verifyMfaChallenge(allocator, &pool, &users.session_pepper, chal1, &code1_buf, now)) == null);

    // Single-use recovery code works once, then rejected
    try std.testing.expectEqual(u.id, (try totp.verifyMfaChallenge(allocator, &pool, &users.session_pepper, chal1, setup.recovery_codes[0], now)).?);
    const chal2 = try totp.createMfaChallenge(allocator, io, &pool, &users.session_pepper, u.id, now);
    defer allocator.free(chal2);
    try std.testing.expect((try totp.verifyMfaChallenge(allocator, &pool, &users.session_pepper, chal2, setup.recovery_codes[0], now)) == null);
}

test "case 7: magic link & webauthn COSE EdDSA verification" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const db_path = try uniqueDbPath(allocator);
    defer cleanupDb(allocator, db_path);

    var pool = try z_server_db.Pool.init(allocator, io, .{ .path = db_path, .pool_size = 2 });
    defer pool.deinit();

    var users = try z_server_users.Users.init(allocator, io, &pool, .{
        .password_config = fast_pw_config,
        .session_pepper = TEST_PEPPER,
    });
    defer users.deinit();

    var u = try users.register("passless@example.com", "strongPass123");
    defer u.deinit(allocator);

    // 1. Magic Link
    const now: i64 = 1_700_000_000;
    const ml_tok = try z_server_users.magic_link.issueMagicToken(allocator, io, &pool, &users.session_pepper, u.id, 600, now);
    defer allocator.free(ml_tok);

    const mu = (try z_server_users.magic_link.consumeMagicToken(allocator, &pool, &users.session_pepper, ml_tok, now)).?;
    defer allocator.free(mu.scopes);
    try std.testing.expectEqual(u.id, mu.user_id);
    try std.testing.expect((try z_server_users.magic_link.consumeMagicToken(allocator, &pool, &users.session_pepper, ml_tok, now)) == null);

    // 2. WebAuthn COSE Ed25519
    const kp = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x42));
    const pk_bytes = kp.public_key.toBytes();
    // Build minimal CBOR COSE map: {1: 1, 3: -8, -2: bstr(32)}
    var cose_buf: [42]u8 = undefined;
    cose_buf[0] = 0xa3; // map(3)
    cose_buf[1] = 0x01; // 1
    cose_buf[2] = 0x01; // 1 (OKP)
    cose_buf[3] = 0x03; // 3
    cose_buf[4] = 0x27; // -8 (EdDSA)
    cose_buf[5] = 0x21; // -2
    cose_buf[6] = 0x58; // bstr(32)
    cose_buf[7] = 32;
    @memcpy(cose_buf[8..40], &pk_bytes);

    const cose = try z_server_users.webauthn.parseCoseKey(cose_buf[0..40]);
    try z_server_users.webauthn.registerCredential(&pool, u.id, "cred-1", cose, 1, allocator);

    var auth_data: [37]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("localhost", auth_data[0..32], .{});
    auth_data[32] = 0x01; // UP=1
    std.mem.writeInt(u32, auth_data[33..37], 2, .big);

    const cd_json = "{\"type\":\"webauthn.get\",\"challenge\":\"ch1\",\"origin\":\"https://localhost\"}";
    var cd_hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(cd_json, &cd_hash, .{});
    var msg: [69]u8 = undefined;
    @memcpy(msg[0..37], &auth_data);
    @memcpy(msg[37..69], &cd_hash);
    const sig = try kp.sign(&msg, null);
    const sig_bytes = sig.toBytes();

    const ok = (try z_server_users.webauthn.verifyAssertion(allocator, &pool, "cred-1", &auth_data, cd_json, &sig_bytes, 2)).?;
    defer allocator.free(ok.scopes);
    try std.testing.expectEqual(u.id, ok.user_id);

    // Sign count rollback rejected
    try std.testing.expect((try z_server_users.webauthn.verifyAssertion(allocator, &pool, "cred-1", &auth_data, cd_json, &sig_bytes, 2)) == null);
}

test "case 3: OIDC state, discovery, id_token claims, and federated user linking" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const oidc = z_server_users.oidc;
    const db_path = try uniqueDbPath(allocator);
    defer cleanupDb(allocator, db_path);

    var pool = try z_server_db.Pool.init(allocator, io, .{ .path = db_path, .pool_size = 2 });
    defer pool.deinit();
    var users = try z_server_users.Users.init(allocator, io, &pool, .{
        .password_config = fast_pw_config,
        .session_pepper = TEST_PEPPER,
    });
    defer users.deinit();

    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();

    const disc = try oidc.parseDiscoveryJson(arena.allocator(),
        \\{"issuer":"https://accounts.google.com","authorization_endpoint":"https://accounts.google.com/o/oauth2/v2/auth","token_endpoint":"https://oauth2.googleapis.com/token"}
    );
    try std.testing.expectEqualStrings("https://accounts.google.com", disc.issuer);

    const now: i64 = 1_700_000_000;
    var start = try oidc.beginLogin(allocator, io, &pool, &users.session_pepper, .{
        .name = "google",
        .issuer = disc.issuer,
        .authorization_endpoint = disc.authorization_endpoint,
        .token_endpoint = disc.token_endpoint,
        .client_id = "cid-123",
        .redirect_uri = "https://app.local/cb",
    }, now);
    defer start.deinit(allocator);

    var st_rec = (try oidc.consumeState(allocator, &pool, &users.session_pepper, "google", start.state, now)).?;
    defer st_rec.deinit(allocator);
    try std.testing.expect((try oidc.consumeState(allocator, &pool, &users.session_pepper, "google", start.state, now)) == null);

    // Build mock id_token JWT payload
    const enc = std.base64.url_safe_no_pad.Encoder;
    const pjson = try std.fmt.allocPrint(
        arena.allocator(),
        "{{\"iss\":\"https://accounts.google.com\",\"sub\":\"g-999\",\"aud\":\"cid-123\",\"nonce\":\"{s}\",\"email\":\"sso@example.com\",\"email_verified\":true,\"exp\":{d}}}",
        .{ st_rec.nonce, now + 600 },
    );
    const pb64 = try arena.allocator().alloc(u8, enc.calcSize(pjson.len));
    _ = enc.encode(pb64, pjson);
    const mock_id_token = try std.fmt.allocPrint(arena.allocator(), "eyJhbGciOiJSUzI1NiJ9.{s}.sig", .{pb64});

    const claims = try oidc.validateIdTokenClaims(arena.allocator(), mock_id_token, "https://accounts.google.com", "cid-123", st_rec.nonce, now);
    try std.testing.expectEqualStrings("g-999", claims.sub);
    try std.testing.expectError(error.InvalidIdTokenNonce, oidc.validateIdTokenClaims(arena.allocator(), mock_id_token, "https://accounts.google.com", "cid-123", "wrong-nonce", now));

    const linked = try oidc.linkOrCreateUser(allocator, &pool, "google", claims.sub, claims.email, claims.email_verified, "items:read");
    defer allocator.free(linked.scopes);
    try std.testing.expect(linked.user_id > 0);
}

test "argon2id concurrency cap returns ServerBusy when slots exhausted" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const db_path = try uniqueDbPath(allocator);
    defer cleanupDb(allocator, db_path);

    var pool = try z_server_db.Pool.init(allocator, io, .{ .path = db_path, .pool_size = 2 });
    defer pool.deinit();

    var users = try z_server_users.Users.init(allocator, io, &pool, .{
        .password_config = fast_pw_config,
        .session_pepper = TEST_PEPPER,
        .max_concurrent_hashes = 2,
    });
    defer users.deinit();

    // Simulate 2 active hash slots in flight
    users.active_hashes.store(2, .seq_cst);
    try std.testing.expectError(error.ServerBusy, users.register("busy@example.com", "strongPass123"));
    users.active_hashes.store(0, .seq_cst);
}
