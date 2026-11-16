const std = @import("std");

pub const PasswordConfig = struct {
    memory_kib: u32 = 19456,
    iterations: u32 = 2,
    parallelism: u32 = 1,
    min_length: u8 = 12,
    max_length: u16 = 128,
};

pub fn hashPassword(
    allocator: std.mem.Allocator,
    io: std.Io,
    password: []const u8,
    config: PasswordConfig,
) ![]u8 {
    var buf: [128]u8 = undefined;
    const str = try std.crypto.pwhash.argon2.strHash(
        password,
        .{
            .allocator = allocator,
            .params = .{
                .t = config.iterations,
                .m = config.memory_kib,
                .p = @intCast(config.parallelism),
            },
            .mode = .argon2id,
        },
        &buf,
        io,
    );
    return allocator.dupe(u8, str);
}

pub fn verifyPassword(
    allocator: std.mem.Allocator,
    io: std.Io,
    stored_hash: []const u8,
    password: []const u8,
) !bool {
    std.crypto.pwhash.argon2.strVerify(
        stored_hash,
        password,
        .{ .allocator = allocator },
        io,
    ) catch |err| switch (err) {
        error.PasswordVerificationFailed => return false,
        else => return err,
    };
    return true;
}
