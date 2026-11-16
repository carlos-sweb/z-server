const std = @import("std");
const z_server_users = @import("z_server_users");
const z_server_db = @import("z_server_db");

const Pool = z_server_db.Pool;
const Users = z_server_users.Users;

const TEST_PASSWORD_CONFIG = z_server_users.PasswordConfig{
    .memory_kib = 64, // fast for testing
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
    });
    defer users.deinit();

    const long_pass: [129]u8 = @splat('A');
    try std.testing.expectError(error.InvalidPassword, users.register("eve@example.com", &long_pass));
}
