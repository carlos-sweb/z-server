const std = @import("std");

pub const zsqlite = @import("zsqlite");
pub const c = zsqlite.raw;
pub const pool = @import("pool.zig");
pub const sqlite = @import("sqlite.zig");
pub const schema = @import("schema.zig");

pub const Pool = pool.Pool;
pub const ConnLease = pool.ConnLease;
pub const Conn = sqlite.Conn;
pub const Stmt = sqlite.Stmt;
pub const Statement = sqlite.Stmt;
pub const Step = sqlite.Step;
pub const Error = sqlite.Error;
pub const sqliteBusyCount = sqlite.sqliteBusyCount;

pub const SqliteSynchronous = pool.SqliteSynchronous;
pub const Options = pool.Options;

pub const Metrics = struct {
    busy: std.atomic.Value(u64) = .init(0),
    query_ns: struct {
        select: std.atomic.Value(u64) = .init(0),
        insert: std.atomic.Value(u64) = .init(0),
        update: std.atomic.Value(u64) = .init(0),
        delete: std.atomic.Value(u64) = .init(0),
    } = .{},
    query_count: [4]std.atomic.Value(u64) = .{
        .init(0),
        .init(0),
        .init(0),
        .init(0),
    },
};
pub var metrics: Metrics = .{};

var initialized = std.atomic.Value(bool).init(false);

fn initLibraryInternal() void {
    if (!zsqlite.isThreadSafe()) {
        @panic("sqlite built without threadsafe");
    }
    _ = zsqlite.raw.sqlite3_config(zsqlite.raw.SQLITE_CONFIG_SERIALIZED);
}

/// Initializes sqlite3_config(SQLITE_CONFIG_SERIALIZED). Idempotent and thread-safe.
pub fn initLibrary() void {
    if (initialized.swap(true, .seq_cst)) return;
    initLibraryInternal();
}

pub fn libversion() []const u8 {
    return zsqlite.libVersion();
}
