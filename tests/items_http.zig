const std = @import("std");
const httpz = @import("httpz");
const app = @import("app");

test "POST /items valid json returns 201 id" {
    var env = try TestEnv.init();
    defer env.deinit();
    var ht = httpz.testing.init(.{});
    defer ht.deinit();
    ht.url("/items");
    ht.json(.{ .name = "foo", .payload = .{ .k = 1 } });

    try app.items.create(&env.app, ht.req, ht.res);

    try ht.expectStatus(201);
    try ht.expectJson(.{ .id = 1 });
}

test "GET /items returns inserted item" {
    var env = try TestEnv.init();
    defer env.deinit();
    try insertFoo(&env);

    var ht = httpz.testing.init(.{});
    defer ht.deinit();
    ht.url("/items");

    try app.items.list(&env.app, ht.req, ht.res);

    try ht.expectStatus(200);
    try ht.expectJson(.{.{ .id = 1, .name = "foo" }});
}

test "GET /items/:id returns item" {
    var env = try TestEnv.init();
    defer env.deinit();
    try insertFoo(&env);

    var ht = httpz.testing.init(.{});
    defer ht.deinit();
    ht.url("/items/1");
    ht.param("id", "1");

    try app.items.getItem(&env.app, ht.req, ht.res);

    try ht.expectStatus(200);
    try ht.expectJson(.{
        .id = 1,
        .name = "foo",
        .payload = .{ .k = 1 },
    });
}

test "GET /items/9999 returns 404" {
    var env = try TestEnv.init();
    defer env.deinit();

    var ht = httpz.testing.init(.{});
    defer ht.deinit();
    ht.url("/items/9999");
    ht.param("id", "9999");

    try app.items.getItem(&env.app, ht.req, ht.res);

    try ht.expectStatus(404);
}

test "POST /items invalid json returns 400" {
    var env = try TestEnv.init();
    defer env.deinit();

    var ht = httpz.testing.init(.{});
    defer ht.deinit();
    ht.url("/items");
    ht.body("not json");

    try app.items.create(&env.app, ht.req, ht.res);

    try ht.expectStatus(400);
}

const TestEnv = struct {
    allocator: std.mem.Allocator,
    db_path: [:0]u8,
    app: app.App,

    fn init() !TestEnv {
        const allocator = std.testing.allocator;
        const io = std.testing.io;
        app.sqlite.initLibrary();
        var n: u64 = undefined;
        io.random(std.mem.asBytes(&n));
        const path = try std.fmt.allocPrintSentinel(allocator, "/tmp/z-server-test-{d}.db", .{n}, 0);
        const db = try app.pool.Pool.init(allocator, io, .{ .path = path, .pool_size = 4 });
        const cache = try app.cache_mod.Cache.init(allocator, 512);
        return .{
            .allocator = allocator,
            .db_path = path,
            .app = .{ .db = db, .cache = cache, .allocator = allocator, .io = io, .handler_threads = 4, .sqlite_pool = 4 },
        };
    }

    fn deinit(self: *TestEnv) void {
        self.app.db.deinit();
        self.app.cache.deinit();
        const io = self.app.io;
        std.Io.Dir.deleteFileAbsolute(io, self.db_path) catch {};
        const wal = std.fmt.allocPrintSentinel(self.allocator, "{s}-wal", .{self.db_path}, 0) catch {
            self.allocator.free(self.db_path);
            return;
        };
        defer self.allocator.free(wal);
        std.Io.Dir.deleteFileAbsolute(io, wal) catch {};
        const shm = std.fmt.allocPrintSentinel(self.allocator, "{s}-shm", .{self.db_path}, 0) catch {
            self.allocator.free(self.db_path);
            return;
        };
        defer self.allocator.free(shm);
        std.Io.Dir.deleteFileAbsolute(io, shm) catch {};
        self.allocator.free(self.db_path);
    }
};

fn insertFoo(env: *TestEnv) !void {
    var ht = httpz.testing.init(.{});
    defer ht.deinit();
    ht.json(.{ .name = "foo", .payload = .{ .k = 1 } });
    try app.items.create(&env.app, ht.req, ht.res);
    try ht.expectStatus(201);
}

test "GET /items/:id first call is MISS" {
    var env = try TestEnv.init();
    defer env.deinit();
    try insertFoo(&env);

    var ht = httpz.testing.init(.{});
    defer ht.deinit();
    ht.url("/items/1");
    ht.param("id", "1");
    try app.items.getItem(&env.app, ht.req, ht.res);
    try ht.expectStatus(200);
    try ht.expectHeader("X-Cache", "MISS");
}

test "GET /items/:id second call is HIT" {
    var env = try TestEnv.init();
    defer env.deinit();
    try insertFoo(&env);

    var miss = httpz.testing.init(.{});
    defer miss.deinit();
    miss.url("/items/1");
    miss.param("id", "1");
    try app.items.getItem(&env.app, miss.req, miss.res);
    try miss.expectStatus(200);
    try miss.expectHeader("X-Cache", "MISS");
    const miss_body = try miss.getBody();

    var hit = httpz.testing.init(.{});
    defer hit.deinit();
    hit.url("/items/1");
    hit.param("id", "1");
    try app.items.getItem(&env.app, hit.req, hit.res);
    try hit.expectStatus(200);
    try hit.expectHeader("X-Cache", "HIT");
    const hit_body = try hit.getBody();
    try std.testing.expectEqualStrings(miss_body, hit_body);
}

test "PUT invalidates" {
    var env = try TestEnv.init();
    defer env.deinit();
    try insertFoo(&env);

    var miss = httpz.testing.init(.{});
    defer miss.deinit();
    miss.param("id", "1");
    try app.items.getItem(&env.app, miss.req, miss.res);
    try miss.expectHeader("X-Cache", "MISS");

    var put = httpz.testing.init(.{});
    defer put.deinit();
    put.param("id", "1");
    put.json(.{ .name = "new", .payload = .{ .k = 2 } });
    try app.items.putItem(&env.app, put.req, put.res);
    try put.expectStatus(200);

    var after = httpz.testing.init(.{});
    defer after.deinit();
    after.param("id", "1");
    try app.items.getItem(&env.app, after.req, after.res);
    try after.expectStatus(200);
    try after.expectHeader("X-Cache", "MISS");
    try after.expectJson(.{ .id = 1, .name = "new", .payload = .{ .k = 2 } });

    var hit = httpz.testing.init(.{});
    defer hit.deinit();
    hit.param("id", "1");
    try app.items.getItem(&env.app, hit.req, hit.res);
    try hit.expectStatus(200);
    try hit.expectHeader("X-Cache", "HIT");
}

test "DELETE invalidates" {
    var env = try TestEnv.init();
    defer env.deinit();
    try insertFoo(&env);

    var get = httpz.testing.init(.{});
    defer get.deinit();
    get.param("id", "1");
    try app.items.getItem(&env.app, get.req, get.res);
    try get.expectStatus(200);

    var del = httpz.testing.init(.{});
    defer del.deinit();
    del.param("id", "1");
    try app.items.deleteItem(&env.app, del.req, del.res);
    try del.expectStatus(204);

    var missing = httpz.testing.init(.{});
    defer missing.deinit();
    missing.param("id", "1");
    try app.items.getItem(&env.app, missing.req, missing.res);
    try missing.expectStatus(404);
}

test "value between 32 and 64 KiB is not cached" {
    var env = try TestEnv.init();
    defer env.deinit();

    const filler = try env.allocator.alloc(u8, 40000);
    defer env.allocator.free(filler);
    @memset(filler, 'x');

    var post = httpz.testing.init(.{});
    defer post.deinit();
    post.json(.{ .name = "big", .payload = .{ .data = filler } });
    try app.items.create(&env.app, post.req, post.res);
    try post.expectStatus(201);

    var first = httpz.testing.init(.{});
    defer first.deinit();
    first.param("id", "1");
    try app.items.getItem(&env.app, first.req, first.res);
    try first.expectStatus(200);
    try first.expectHeader("X-Cache", "MISS");

    var second = httpz.testing.init(.{});
    defer second.deinit();
    second.param("id", "1");
    try app.items.getItem(&env.app, second.req, second.res);
    try second.expectStatus(200);
    try second.expectHeader("X-Cache", "MISS");
}

test "value under 32 KiB is cached" {
    var env = try TestEnv.init();
    defer env.deinit();

    const filler = try env.allocator.alloc(u8, 30000);
    defer env.allocator.free(filler);
    @memset(filler, 'x');

    var post = httpz.testing.init(.{});
    defer post.deinit();
    post.json(.{ .name = "ok", .payload = .{ .data = filler } });
    try app.items.create(&env.app, post.req, post.res);
    try post.expectStatus(201);

    var first = httpz.testing.init(.{});
    defer first.deinit();
    first.param("id", "1");
    try app.items.getItem(&env.app, first.req, first.res);
    try first.expectStatus(200);
    try first.expectHeader("X-Cache", "MISS");

    var second = httpz.testing.init(.{});
    defer second.deinit();
    second.param("id", "1");
    try app.items.getItem(&env.app, second.req, second.res);
    try second.expectStatus(200);
    try second.expectHeader("X-Cache", "HIT");
}

test "concurrent PUT to same id keeps cache coherent" {
    var env = try TestEnv.init();
    defer env.deinit();
    try insertFoo(&env);

    const Worker = struct {
        app: *app.App,
        idx: u8,

        fn run(self: *@This()) void {
            var ht = httpz.testing.init(.{});
            defer ht.deinit();
            ht.param("id", "1");
            var name_buf: [8]u8 = undefined;
            const name = std.fmt.bufPrint(&name_buf, "t{d}", .{self.idx}) catch return;
            ht.json(.{ .name = name, .payload = .{ .n = self.idx } });
            app.items.putItem(self.app, ht.req, ht.res) catch return;
        }
    };

    var workers: [10]Worker = undefined;
    var threads: [10]std.Thread = undefined;
    for (0..10) |i| {
        workers[i] = .{ .app = &env.app, .idx = @intCast(i) };
        threads[i] = try std.Thread.spawn(.{}, Worker.run, .{&workers[i]});
    }
    for (threads) |t| t.join();

    var miss = httpz.testing.init(.{});
    defer miss.deinit();
    miss.param("id", "1");
    try app.items.getItem(&env.app, miss.req, miss.res);
    try miss.expectStatus(200);
    try miss.expectHeader("X-Cache", "MISS");
    const miss_body = try miss.getBody();
    const parsed = try miss.getJson();
    const name = parsed.object.get("name").?.string;
    try std.testing.expect(name.len >= 2 and name[0] == 't');

    var hit = httpz.testing.init(.{});
    defer hit.deinit();
    hit.param("id", "1");
    try app.items.getItem(&env.app, hit.req, hit.res);
    try hit.expectStatus(200);
    try hit.expectHeader("X-Cache", "HIT");
    const hit_body = try hit.getBody();
    try std.testing.expectEqualStrings(miss_body, hit_body);
}

test "PUT non-existent returns 404" {
    var env = try TestEnv.init();
    defer env.deinit();
    var ht = httpz.testing.init(.{});
    defer ht.deinit();
    ht.param("id", "9999");
    ht.json(.{ .name = "x", .payload = .{ .k = 1 } });
    try app.items.putItem(&env.app, ht.req, ht.res);
    try ht.expectStatus(404);
}

test "DELETE non-existent returns 404" {
    var env = try TestEnv.init();
    defer env.deinit();
    var ht = httpz.testing.init(.{});
    defer ht.deinit();
    ht.param("id", "9999");
    try app.items.deleteItem(&env.app, ht.req, ht.res);
    try ht.expectStatus(404);
}

test "GET /items empty returns []" {
    var env = try TestEnv.init();
    defer env.deinit();

    var ht = httpz.testing.init(.{});
    defer ht.deinit();
    ht.url("/items");

    try app.items.list(&env.app, ht.req, ht.res);

    try ht.expectStatus(200);
    const body = try ht.getBody();
    try std.testing.expectEqualStrings("[]", body);
}

test "GET /items returns multiple items ordered by id DESC" {
    var env = try TestEnv.init();
    defer env.deinit();
    try insertFoo(&env);

    var post2 = httpz.testing.init(.{});
    defer post2.deinit();
    post2.json(.{ .name = "bar", .payload = .{ .k = 2 } });
    try app.items.create(&env.app, post2.req, post2.res);
    try post2.expectStatus(201);

    var ht = httpz.testing.init(.{});
    defer ht.deinit();
    ht.url("/items");
    try app.items.list(&env.app, ht.req, ht.res);

    try ht.expectStatus(200);
    try ht.expectJson(.{
        .{ .id = 2, .name = "bar" },
        .{ .id = 1, .name = "foo" },
    });
}

test "GET /items/:id falls back to string for non-json payload" {
    var env = try TestEnv.init();
    defer env.deinit();

    {
        var lease = try env.app.db.acquire();
        defer lease.deinit();
        var stmt = try lease.conn.prepare("INSERT INTO items (name, payload) VALUES (?, ?);");
        defer stmt.finalize();
        try stmt.bindText(1, "legacy");
        try stmt.bindText(2, "plain-text-payload");
        _ = try stmt.step();
    }

    var ht = httpz.testing.init(.{});
    defer ht.deinit();
    ht.param("id", "1");
    try app.items.getItem(&env.app, ht.req, ht.res);

    try ht.expectStatus(200);
    try ht.expectJson(.{
        .id = 1,
        .name = "legacy",
        .payload = "plain-text-payload",
    });
}

test "wrapAuth with users enabled requires valid session across API" {
    var env = try TestEnv.init();
    defer env.deinit();

    var users = try app.z_server_users.Users.init(env.allocator, env.app.io, &env.app.db, .{
        .session_pepper = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        .session_ttl_s = 3600,
        .password_config = .{
            .memory_kib = 32,
            .iterations = 1,
            .parallelism = 1,
            .min_length = 8,
            .max_length = 128,
        },
    });
    defer users.deinit();
    env.app.users = &users;

    const protected_list = app.wrapAuth("items:read", app.items.list);
    const protected_create = app.wrapAuth("items:write", app.items.create);

    // 1. Missing session -> 401
    {
        var ht = httpz.testing.init(.{});
        defer ht.deinit();
        ht.url("/items");
        try protected_list(&env.app, ht.req, ht.res);
        try ht.expectStatus(401);
    }

    // 2. Invalid session -> 401
    {
        var ht = httpz.testing.init(.{});
        defer ht.deinit();
        ht.url("/items");
        ht.header("authorization", "Bearer zs_sess_invalid_token_123");
        try protected_list(&env.app, ht.req, ht.res);
        try ht.expectStatus(401);
    }

    // 3. Register + Login -> valid session
    var user = try users.register("api@example.com", "strongpassword123");
    defer user.deinit(env.allocator);
    var sess = try users.login("api@example.com", "strongpassword123", null, null);
    defer sess.deinit(env.allocator);

    const auth_hdr = try std.fmt.allocPrint(env.allocator, "Bearer {s}", .{sess.session_id});
    defer env.allocator.free(auth_hdr);

    // 4. POST /items with valid session -> 201
    {
        var ht = httpz.testing.init(.{});
        defer ht.deinit();
        ht.url("/items");
        ht.header("authorization", auth_hdr);
        ht.json(.{ .name = "secured", .payload = .{ .ok = true } });
        try protected_create(&env.app, ht.req, ht.res);
        try ht.expectStatus(201);
    }

    // 5. GET /items with valid session -> 200
    {
        var ht = httpz.testing.init(.{});
        defer ht.deinit();
        ht.url("/items");
        ht.header("authorization", auth_hdr);
        try protected_list(&env.app, ht.req, ht.res);
        try ht.expectStatus(200);
        try ht.expectJson(.{.{ .id = 1, .name = "secured" }});
    }

    // 6. Logout revokes session -> 401
    try users.logout(sess.session_id);
    {
        var ht = httpz.testing.init(.{});
        defer ht.deinit();
        ht.url("/items");
        ht.header("authorization", auth_hdr);
        try protected_list(&env.app, ht.req, ht.res);
        try ht.expectStatus(401);
    }
}

test "cookie sessions + CSRF protection across API" {
    var env = try TestEnv.init();
    defer env.deinit();

    var users = try app.z_server_users.Users.init(env.allocator, env.app.io, &env.app.db, .{
        .session_pepper = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        .session_ttl_s = 3600,
        .password_config = .{
            .memory_kib = 32,
            .iterations = 1,
            .parallelism = 1,
            .min_length = 8,
            .max_length = 128,
        },
    });
    defer users.deinit();
    env.app.users = &users;
    env.app.users_cookie = .{
        .cookie_enabled = true,
        .cookie_secure = true,
        .cookie_same_site = .lax,
        .csrf_enabled = true,
    };

    var user = try users.register("cookie@example.com", "strongpassword123");
    defer user.deinit(env.allocator);

    // 1. Login sets HttpOnly session cookie and JS-readable CSRF cookie
    var login_ht = httpz.testing.init(.{});
    defer login_ht.deinit();
    login_ht.url("/auth/login");
    login_ht.json(.{ .email = "cookie@example.com", .password = "strongpassword123" });
    try app.handleLogin(&env.app, login_ht.req, login_ht.res);
    try login_ht.expectStatus(200);

    const login_json = try login_ht.getJson();
    const sess_id = login_json.object.get("session_id").?.string;
    const csrf_tok = login_json.object.get("csrf_token").?.string;

    var saw_session_cookie = false;
    var saw_csrf_cookie = false;
    for (0..login_ht.res.headers.len) |i| {
        if (std.ascii.eqlIgnoreCase(login_ht.res.headers.keys[i], "Set-Cookie")) {
            const val = login_ht.res.headers.values[i];
            if (std.mem.indexOf(u8, val, "zs_session=") != null) {
                saw_session_cookie = true;
                try std.testing.expect(std.mem.indexOf(u8, val, "HttpOnly") != null);
                try std.testing.expect(std.mem.indexOf(u8, val, "Secure") != null);
                try std.testing.expect(std.mem.indexOf(u8, val, "SameSite=Lax") != null);
            } else if (std.mem.indexOf(u8, val, "zs_csrf=") != null) {
                saw_csrf_cookie = true;
                try std.testing.expect(std.mem.indexOf(u8, val, "HttpOnly") == null);
                try std.testing.expect(std.mem.indexOf(u8, val, "Secure") != null);
                try std.testing.expect(std.mem.indexOf(u8, val, "SameSite=Lax") != null);
            }
        }
    }
    try std.testing.expect(saw_session_cookie);
    try std.testing.expect(saw_csrf_cookie);

    const cookie_hdr = try std.fmt.allocPrint(env.allocator, "zs_session={s}; zs_csrf={s}", .{ sess_id, csrf_tok });
    defer env.allocator.free(cookie_hdr);

    const protected_list = app.wrapAuth("items:read", app.items.list);
    const protected_create = app.wrapAuth("items:write", app.items.create);
    const protected_delete = app.wrapAuth("items:write", app.items.deleteItem);

    // 2. GET /auth/whoami via cookie -> 200
    {
        var ht = httpz.testing.init(.{});
        defer ht.deinit();
        ht.url("/auth/whoami");
        ht.header("cookie", cookie_hdr);
        try app.handleWhoami(&env.app, ht.req, ht.res);
        try ht.expectStatus(200);
        try ht.expectJson(.{ .email = "cookie@example.com" });
    }

    // 3. GET /items via cookie (no CSRF header needed on safe GET) -> 200
    {
        var ht = httpz.testing.init(.{});
        defer ht.deinit();
        ht.url("/items");
        ht.header("cookie", cookie_hdr);
        try protected_list(&env.app, ht.req, ht.res);
        try ht.expectStatus(200);
    }

    // 4. POST /items via cookie WITHOUT X-CSRF-Token -> 403 csrf_invalid
    {
        var ht = httpz.testing.init(.{});
        defer ht.deinit();
        ht.req.method = .POST;
        ht.url("/items");
        ht.header("cookie", cookie_hdr);
        ht.json(.{ .name = "blocked", .payload = .{ .ok = false } });
        try protected_create(&env.app, ht.req, ht.res);
        try ht.expectStatus(403);
        try ht.expectJson(.{ .@"error" = "csrf_invalid" });
    }

    // 5. POST /items via cookie WITH tampered X-CSRF-Token -> 403 csrf_invalid
    {
        var ht = httpz.testing.init(.{});
        defer ht.deinit();
        ht.req.method = .POST;
        ht.url("/items");
        ht.header("cookie", cookie_hdr);
        ht.header("x-csrf-token", "tampered_token_value");
        ht.json(.{ .name = "blocked", .payload = .{ .ok = false } });
        try protected_create(&env.app, ht.req, ht.res);
        try ht.expectStatus(403);
    }

    // 6. POST /items via cookie WITH valid X-CSRF-Token -> 201
    {
        var ht = httpz.testing.init(.{});
        defer ht.deinit();
        ht.req.method = .POST;
        ht.url("/items");
        ht.header("cookie", cookie_hdr);
        ht.header("x-csrf-token", csrf_tok);
        ht.json(.{ .name = "cookie-item", .payload = .{ .ok = true } });
        try protected_create(&env.app, ht.req, ht.res);
        try ht.expectStatus(201);
    }

    // 7. DELETE /items/1 via cookie WITHOUT X-CSRF-Token -> 403
    {
        var ht = httpz.testing.init(.{});
        defer ht.deinit();
        ht.req.method = .DELETE;
        ht.url("/items/1");
        ht.param("id", "1");
        ht.header("cookie", cookie_hdr);
        try protected_delete(&env.app, ht.req, ht.res);
        try ht.expectStatus(403);
    }

    // 8. DELETE /items/1 via cookie WITH valid X-CSRF-Token -> 204
    {
        var ht = httpz.testing.init(.{});
        defer ht.deinit();
        ht.req.method = .DELETE;
        ht.url("/items/1");
        ht.param("id", "1");
        ht.header("cookie", cookie_hdr);
        ht.header("x-csrf-token", csrf_tok);
        try protected_delete(&env.app, ht.req, ht.res);
        try ht.expectStatus(204);
    }

    // 9. GET /auth/csrf rotates/returns fresh token
    {
        var ht = httpz.testing.init(.{});
        defer ht.deinit();
        ht.url("/auth/csrf");
        ht.header("cookie", cookie_hdr);
        try app.handleCsrf(&env.app, ht.req, ht.res);
        try ht.expectStatus(200);
        const csrf_json = try ht.getJson();
        const new_tok = csrf_json.object.get("csrf_token").?.string;
        try std.testing.expectEqual(@as(usize, app.z_server_users.csrf.CSRF_TOKEN_LEN), new_tok.len);
    }

    // 10. POST /auth/logout via cookie WITHOUT CSRF -> 403
    {
        var ht = httpz.testing.init(.{});
        defer ht.deinit();
        ht.req.method = .POST;
        ht.url("/auth/logout");
        ht.header("cookie", cookie_hdr);
        try app.handleLogout(&env.app, ht.req, ht.res);
        try ht.expectStatus(403);
    }

    // 11. POST /auth/logout via cookie WITH CSRF -> 200 and clears cookies
    {
        var ht = httpz.testing.init(.{});
        defer ht.deinit();
        ht.req.method = .POST;
        ht.url("/auth/logout");
        ht.header("cookie", cookie_hdr);
        ht.header("x-csrf-token", csrf_tok);
        try app.handleLogout(&env.app, ht.req, ht.res);
        try ht.expectStatus(200);
        const logout_cookies = ht.res.headers.get("Set-Cookie").?;
        try std.testing.expect(std.mem.indexOf(u8, logout_cookies, "Max-Age=0") != null);
    }

    // 12. Revoked cookie session -> 401
    {
        var ht = httpz.testing.init(.{});
        defer ht.deinit();
        ht.url("/items");
        ht.header("cookie", cookie_hdr);
        try protected_list(&env.app, ht.req, ht.res);
        try ht.expectStatus(401);
    }
}

test "oauth authorize GET/POST + CSRF + PKCE end-to-end" {
    var env = try TestEnv.init();
    defer env.deinit();

    var users = try app.z_server_users.Users.init(env.allocator, env.app.io, &env.app.db, .{
        .session_pepper = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        .session_ttl_s = 3600,
        .password_config = .{ .memory_kib = 32, .iterations = 1, .parallelism = 1, .min_length = 8, .max_length = 128 },
    });
    defer users.deinit();
    env.app.users = &users;
    env.app.users_cookie = .{ .cookie_enabled = true, .cookie_secure = true, .cookie_same_site = .lax, .csrf_enabled = true };

    var auth_mod = try app.z_server_auth.Authenticator.init(env.allocator, env.app.io, &env.app.db, .{
        .pepper = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        .require_https = false,
    });
    defer auth_mod.deinit();
    env.app.auth = &auth_mod;

    var jwt_mod = try app.z_server_jwt.Authenticator.init(env.allocator, env.app.io, &env.app.db, .{
        .secret = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
        .require_https = false,
    });
    defer jwt_mod.deinit();
    env.app.jwt_auth = &jwt_mod;

    var te = try app.z_server_token.TokenEndpoint.init(env.allocator, env.app.io, &auth_mod, &jwt_mod, .{
        .auth_code_enabled = true,
        .auth_code_ttl_s = 120,
        .require_pkce = true,
        .allow_plain_pkce = false,
    });
    defer te.deinit();
    env.app.token_endpoint = &te;

    const redirect_uri = "https://spa.example.com/cb";
    const client = try app.z_server_token.auth_code.createClient(env.allocator, env.app.io, &env.app.db, &jwt_mod.primary_key, .{
        .name = "My SPA",
        .redirect_uris = &.{redirect_uri},
        .allowed_scopes = "items:read",
        .is_public = true,
        .is_trusted = false,
    });
    defer env.allocator.free(client.client_id);

    var u = try users.register("oauth@example.com", "strongpassword123");
    defer u.deinit(env.allocator);
    var sess = try users.login("oauth@example.com", "strongpassword123", null, null);
    defer sess.deinit(env.allocator);

    const csrf_tok = try app.z_server_users.generateCsrfToken(env.allocator, env.app.io, sess.session_id, &users.session_pepper);
    defer env.allocator.free(csrf_tok);

    const cookie_hdr = try std.fmt.allocPrint(env.allocator, "zs_session={s}; zs_csrf={s}", .{ sess.session_id, csrf_tok });
    defer env.allocator.free(cookie_hdr);

    const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    var challenge: [app.z_server_token.pkce.S256_CHALLENGE_LEN]u8 = undefined;
    app.z_server_token.pkce.computeS256Challenge(verifier, &challenge);

    const authz_url = try std.fmt.allocPrint(
        env.allocator,
        "/auth/authorize?response_type=code&client_id={s}&redirect_uri={s}&code_challenge={s}&code_challenge_method=S256&state=xyz123",
        .{ client.client_id, redirect_uri, challenge },
    );
    defer env.allocator.free(authz_url);

    // 1. GET /auth/authorize without session -> 401
    {
        var ht = httpz.testing.init(.{});
        defer ht.deinit();
        ht.url(authz_url);
        try app.handleAuthorizeGet(&env.app, ht.req, ht.res);
        try ht.expectStatus(401);
    }

    // 2. GET /auth/authorize with cookie session -> 200 consent HTML
    {
        var ht = httpz.testing.init(.{});
        defer ht.deinit();
        ht.url(authz_url);
        ht.header("cookie", cookie_hdr);
        try app.handleAuthorizeGet(&env.app, ht.req, ht.res);
        try ht.expectStatus(200);
        const body = try ht.getBody();
        try std.testing.expect(std.mem.indexOf(u8, body, "My SPA") != null);
    }

    // 3. POST /auth/authorize without CSRF -> 403
    {
        var ht = httpz.testing.init(.{});
        defer ht.deinit();
        ht.req.method = .POST;
        ht.url("/auth/authorize");
        ht.header("cookie", cookie_hdr);
        ht.json(.{
            .response_type = "code",
            .client_id = client.client_id,
            .redirect_uri = redirect_uri,
            .code_challenge = &challenge,
            .code_challenge_method = "S256",
            .decision = "approve",
        });
        try app.handleAuthorizePost(&env.app, ht.req, ht.res);
        try ht.expectStatus(403);
    }

    // 4. POST /auth/authorize with CSRF -> 302 Location with ?code=...&state=xyz123
    {
        var ht = httpz.testing.init(.{});
        defer ht.deinit();
        ht.req.method = .POST;
        ht.url("/auth/authorize");
        ht.header("cookie", cookie_hdr);
        ht.header("x-csrf-token", csrf_tok);
        ht.json(.{
            .response_type = "code",
            .client_id = client.client_id,
            .redirect_uri = redirect_uri,
            .code_challenge = &challenge,
            .code_challenge_method = "S256",
            .state = "xyz123",
            .decision = "approve",
        });
        try app.handleAuthorizePost(&env.app, ht.req, ht.res);
        try ht.expectStatus(302);
        const loc = ht.res.headers.get("Location").?;
        try std.testing.expect(std.mem.startsWith(u8, loc, "https://spa.example.com/cb?code=zs_code_"));
        try std.testing.expect(std.mem.endsWith(u8, loc, "&state=xyz123"));
    }
}

test "case 5 + 4: login issues JWT, session-token exchange, and JWKS endpoint" {
    var env = try TestEnv.init();
    defer env.deinit();

    var users = try app.z_server_users.Users.init(env.allocator, env.app.io, &env.app.db, .{
        .session_pepper = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        .session_ttl_s = 3600,
        .password_config = .{ .memory_kib = 32, .iterations = 1, .parallelism = 1, .min_length = 8, .max_length = 128 },
    });
    defer users.deinit();
    env.app.users = &users;
    env.app.users_issue_jwt = true;

    var jwt_mod = try app.z_server_jwt.Authenticator.init(env.allocator, env.app.io, &env.app.db, .{
        .secret = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
        .require_https = false,
        .algorithm = .EdDSA,
        .kid = "human-ed-1",
    });
    defer jwt_mod.deinit();
    env.app.jwt_auth = &jwt_mod;

    var u = try users.register("jwtuser@example.com", "strongpassword123");
    defer u.deinit(env.allocator);

    // 1. Login emits session_id + access_token (EdDSA JWT) + refresh_token
    var login_ht = httpz.testing.init(.{});
    defer login_ht.deinit();
    login_ht.url("/auth/login");
    login_ht.json(.{ .email = "jwtuser@example.com", .password = "strongpassword123" });
    try app.handleLogin(&env.app, login_ht.req, login_ht.res);
    try login_ht.expectStatus(200);

    const ljson = try login_ht.getJson();
    const sess_id = ljson.object.get("session_id").?.string;
    const at = ljson.object.get("access_token").?.string;
    const rt = ljson.object.get("refresh_token").?.string;
    try std.testing.expect(at.len > 20);
    try std.testing.expectEqual(@as(usize, 43), rt.len);

    // 2. Use emitted JWT on protected /items
    const protected_list = app.wrapAuth("items:read", app.items.list);
    {
        var ht = httpz.testing.init(.{});
        defer ht.deinit();
        ht.url("/items");
        const bearer = try std.fmt.allocPrint(env.allocator, "Bearer {s}", .{at});
        defer env.allocator.free(bearer);
        ht.header("authorization", bearer);
        try protected_list(&env.app, ht.req, ht.res);
        try ht.expectStatus(200);
    }

    // 3. Exchange session for fresh JWT via POST /auth/session-token
    {
        var ht = httpz.testing.init(.{});
        defer ht.deinit();
        ht.req.method = .POST;
        ht.url("/auth/session-token");
        const bearer = try std.fmt.allocPrint(env.allocator, "Bearer {s}", .{sess_id});
        defer env.allocator.free(bearer);
        ht.header("authorization", bearer);
        try app.handleSessionToJwt(&env.app, ht.req, ht.res);
        try ht.expectStatus(200);
        const ex = try ht.getJson();
        try std.testing.expect(ex.object.get("access_token").?.string.len > 20);
    }

    // 4. GET /.well-known/jwks.json returns Ed25519 public JWK
    {
        var ht = httpz.testing.init(.{});
        defer ht.deinit();
        ht.url("/.well-known/jwks.json");
        try app.handleJwks(&env.app, ht.req, ht.res);
        try ht.expectStatus(200);
        const body = try ht.getBody();
        try std.testing.expect(std.mem.indexOf(u8, body, "human-ed-1") != null);
    }
}
