//! Thin server adapter over `libzsqlite` preserving `z_server_db` metrics
//! (`query_ns`, `query_count`, `busy_count`) and the `Conn` / `Stmt` API.
//!
//! `columnText` / `columnBlob` slices are borrowed from SQLite and valid only
//! until the next `step` / `reset` / `finalize`. Copy before that when needed.

const std = @import("std");
const zsqlite = @import("zsqlite");
const raw = zsqlite.raw;
const lib = @import("lib.zig");

const SQLITE_BUSY_TIMEOUT: c_int = raw.SQLITE_BUSY | (5 << 8);

fn getMonotonicNs() u64 {
    var ts: std.posix.timespec = undefined;
    if (std.os.linux.clock_gettime(std.os.linux.CLOCK.MONOTONIC, &ts) == 0) {
        return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
    }
    return 0;
}

fn detectQueryType(sql: []const u8) ?usize {
    const trimmed = std.mem.trim(u8, sql, " \t\r\n");
    if (trimmed.len < 6) return null;
    if (std.ascii.startsWithIgnoreCase(trimmed, "SELECT")) return 0;
    if (std.ascii.startsWithIgnoreCase(trimmed, "INSERT")) return 1;
    if (std.ascii.startsWithIgnoreCase(trimmed, "UPDATE")) return 2;
    if (std.ascii.startsWithIgnoreCase(trimmed, "DELETE")) return 3;
    return null;
}

pub const Error = error{
    Busy,
    BusyTimeout,
    Constraint,
    IoErr,
    Corrupt,
    CantOpen,
    Misuse,
    NoMem,
    NotFound,
    Other,
};

pub const Step = enum { row, done };

pub const Conn = struct {
    db: zsqlite.Database,

    pub fn open(path: [:0]const u8) Error!Conn {
        const db = zsqlite.Database.open(path, .{
            .mode = .read_write_create,
            .uri = false,
            .threading = .full_mutex,
            .extended_result_codes = true,
        }) catch |err| return mapZsqliteError(err);
        return .{ .db = db };
    }

    pub fn close(self: Conn) void {
        var db = self.db;
        db.close();
    }

    pub fn rawHandle(self: Conn) *raw.sqlite3 {
        return self.db.handle;
    }

    pub fn exec(self: Conn, sql: [:0]const u8) Error!void {
        var stmt = try self.prepare(sql);
        defer stmt.finalize();
        while (true) {
            switch (try stmt.step()) {
                .row => continue,
                .done => return,
            }
        }
    }

    pub fn prepare(self: Conn, sql: [:0]const u8) Error!Stmt {
        var db = self.db;
        const stmt = db.prepare(sql) catch return mapDbError(&db);
        return .{
            .stmt = stmt,
            .db = db,
            .query_type = detectQueryType(sql),
        };
    }

    pub fn lastInsertRowid(self: Conn) i64 {
        return self.db.lastInsertRowId();
    }

    pub fn changes(self: Conn) i32 {
        return @intCast(self.db.changes());
    }

    pub fn errmsg(self: Conn) []const u8 {
        return self.db.lastError().message;
    }

    /// Connection-local `PRAGMA synchronous` (0=OFF, 1=NORMAL, 2=FULL, 3=EXTRA).
    pub fn readSynchronous(self: Conn) Error!u8 {
        var stmt = try self.prepare("PRAGMA synchronous;");
        defer stmt.finalize();
        switch (try stmt.step()) {
            .row => return @intCast(stmt.columnInt64(0)),
            .done => return error.Other,
        }
    }
};

pub const Stmt = struct {
    stmt: zsqlite.Statement,
    db: zsqlite.Database,
    query_type: ?usize = null,

    pub fn bindInt64(self: Stmt, index: i32, value: i64) Error!void {
        if (index <= 0) return error.Misuse;
        var stmt = self.stmt;
        stmt.bindIndex(@intCast(index), value) catch return mapDbError(&self.db);
    }

    pub fn bindText(self: Stmt, index: i32, value: []const u8) Error!void {
        if (index <= 0) return error.Misuse;
        var stmt = self.stmt;
        stmt.bindIndex(@intCast(index), value) catch return mapDbError(&self.db);
    }

    pub fn bindBlob(self: Stmt, index: i32, value: []const u8) Error!void {
        if (index <= 0) return error.Misuse;
        var stmt = self.stmt;
        stmt.bindIndex(@intCast(index), zsqlite.BlobSlice.init(value)) catch return mapDbError(&self.db);
    }

    pub fn bindNull(self: Stmt, index: i32) Error!void {
        if (index <= 0) return error.Misuse;
        var stmt = self.stmt;
        stmt.bindIndex(@intCast(index), null) catch return mapDbError(&self.db);
    }

    pub fn step(self: Stmt) Error!Step {
        const start_ns = getMonotonicNs();
        var stmt = self.stmt;
        const result = stmt.step();
        const end_ns = getMonotonicNs();
        const dur = if (end_ns > start_ns) end_ns - start_ns else 0;
        if (self.query_type) |qt| {
            switch (qt) {
                0 => _ = lib.metrics.query_ns.select.fetchAdd(dur, .monotonic),
                1 => _ = lib.metrics.query_ns.insert.fetchAdd(dur, .monotonic),
                2 => _ = lib.metrics.query_ns.update.fetchAdd(dur, .monotonic),
                3 => _ = lib.metrics.query_ns.delete.fetchAdd(dur, .monotonic),
                else => {},
            }
            if (qt < 4) {
                _ = lib.metrics.query_count[qt].fetchAdd(1, .monotonic);
            }
        }
        const step_res = result catch return mapDbError(&self.db);
        return switch (step_res) {
            .row => .row,
            .done => .done,
        };
    }

    pub fn columnInt64(self: Stmt, index: i32) i64 {
        var stmt = self.stmt;
        return stmt.row().int(@intCast(index));
    }

    /// Slice is valid only until the next step/reset/finalize.
    pub fn columnText(self: Stmt, index: i32) []const u8 {
        var stmt = self.stmt;
        return stmt.row().text(@intCast(index)) orelse &.{};
    }

    /// Slice is valid only until the next step/reset/finalize.
    pub fn columnBlob(self: Stmt, index: i32) []const u8 {
        var stmt = self.stmt;
        return stmt.row().blob(@intCast(index)) orelse &.{};
    }

    pub fn columnBytes(self: Stmt, index: i32) usize {
        const n = raw.sqlite3_column_bytes(self.stmt.handle, index);
        return if (n > 0) @intCast(n) else 0;
    }

    pub fn copyText(self: Stmt, index: i32, allocator: std.mem.Allocator) std.mem.Allocator.Error![]u8 {
        return allocator.dupe(u8, self.columnText(index));
    }

    pub fn reset(self: Stmt) void {
        var stmt = self.stmt;
        stmt.reset();
    }

    pub fn finalize(self: Stmt) void {
        var stmt = self.stmt;
        stmt.deinit();
    }
};

/// Process-wide SQLITE_BUSY / SQLITE_BUSY_TIMEOUT count. Exposed on /health.
var busy_count: std.atomic.Value(u64) = .init(0);

pub fn sqliteBusyCount() u64 {
    return busy_count.load(.monotonic);
}

fn noteBusy() void {
    _ = busy_count.fetchAdd(1, .monotonic);
    _ = lib.metrics.busy.fetchAdd(1, .monotonic);
}

pub fn mapCode(code: c_int) Error {
    if (code == SQLITE_BUSY_TIMEOUT) {
        noteBusy();
        return error.BusyTimeout;
    }
    return switch (code & 0xff) {
        raw.SQLITE_BUSY => blk: {
            noteBusy();
            break :blk error.Busy;
        },
        raw.SQLITE_CONSTRAINT => error.Constraint,
        raw.SQLITE_IOERR => error.IoErr,
        raw.SQLITE_CORRUPT => error.Corrupt,
        raw.SQLITE_CANTOPEN => error.CantOpen,
        raw.SQLITE_MISUSE => error.Misuse,
        raw.SQLITE_NOMEM => error.NoMem,
        raw.SQLITE_NOTFOUND => error.NotFound,
        else => error.Other,
    };
}

fn mapDbError(db: *const zsqlite.Database) Error {
    return mapCode(db.lastError().extended_code);
}

fn mapZsqliteError(err: zsqlite.Error) Error {
    return switch (err) {
        error.Busy => blk: {
            noteBusy();
            break :blk error.Busy;
        },
        error.Constraint => error.Constraint,
        error.IoError => error.IoErr,
        error.Corrupt => error.Corrupt,
        error.CantOpen => error.CantOpen,
        error.Misuse => error.Misuse,
        error.OutOfMemory => error.NoMem,
        error.NotFound => error.NotFound,
        else => error.Other,
    };
}
