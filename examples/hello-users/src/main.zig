const std = @import("std");
const z_server = @import("z_server");
const z_db = @import("z_server_db");
const z_users = @import("z_server_users");

const App = struct {
    db: *z_db.Pool,
    users: *z_users.Users,
};

const DEFAULT_PEPPER = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

pub fn main(init: std.process.Init) !void {
    z_db.initLibrary();

    std.Io.Dir.cwd().createDirPath(init.io, "data") catch {};

    var db = try z_db.Pool.init(init.gpa, init.io, .{
        .path = "data/hello-users.db",
        .pool_size = 4,
    });
    defer db.deinit();

    const pepper = init.environ_map.get("Z_SERVER_SESSION_PEPPER") orelse DEFAULT_PEPPER;

    var users = try z_users.Users.init(init.gpa, init.io, &db, .{
        .session_pepper = pepper,
        .session_ttl_s = 3600,
        .password_config = .{
            .memory_kib = 4096,
            .iterations = 2,
            .parallelism = 1,
            .min_length = 4,
            .max_length = 128,
        },
    });
    defer users.deinit();

    // Seed usuario inicial: admin / 1234
    if (try users.findByEmail("admin@local.dev")) |existing_const| {
        var existing = existing_const;
        existing.deinit(init.gpa);
    } else {
        var seeded = try users.register("admin@local.dev", "1234");
        seeded.deinit(init.gpa);
    }

    var app = App{
        .db = &db,
        .users = &users,
    };

    var server = try z_server.ServerT(*App).init(init.gpa, init.io, .{
        .bind = "127.0.0.1:9000",
        .handler_ctx = &app,
        .routes = &.{
            .{ .method = .GET, .path = "/", .handler = handleIndex },
            .{ .method = .POST, .path = "/api/login", .handler = handleLogin },
            .{ .method = .POST, .path = "/api/logout", .handler = handleLogout },
            .{ .method = .GET, .path = "/api/me", .handler = handleMe },
        },
    });
    defer server.deinit();

    std.debug.print("hello-users listening on http://127.0.0.1:9000 (admin / 1234)\n", .{});
    try server.serve();
}

fn toInternalEmail(allocator: std.mem.Allocator, username: []const u8) ![]const u8 {
    const trimmed = std.mem.trim(u8, username, " \t\r\n");
    if (std.mem.indexOfScalar(u8, trimmed, '@') != null) {
        return trimmed;
    }
    return std.fmt.allocPrint(allocator, "{s}@local.dev", .{trimmed});
}

fn toDisplayName(email: []const u8) []const u8 {
    if (std.mem.endsWith(u8, email, "@local.dev")) {
        return email[0 .. email.len - "@local.dev".len];
    }
    return email;
}

fn handleIndex(_: *App, _: *z_server.Request, res: *z_server.Response) !void {
    res.content_type = .HTML;
    res.body = index_html;
}

fn handleLogin(app: *App, req: *z_server.Request, res: *z_server.Response) !void {
    const body = req.body() orelse {
        res.status = 400;
        try res.json(.{ .@"error" = "missing_body" }, .{});
        return;
    };

    const LoginReq = struct {
        username: ?[]const u8 = null,
        password: ?[]const u8 = null,
    };
    const parsed = std.json.parseFromSlice(LoginReq, req.arena, body, .{ .ignore_unknown_fields = true }) catch {
        res.status = 400;
        try res.json(.{ .@"error" = "invalid_json" }, .{});
        return;
    };
    defer parsed.deinit();

    const username = parsed.value.username orelse {
        res.status = 400;
        try res.json(.{ .@"error" = "missing_username" }, .{});
        return;
    };
    const password = parsed.value.password orelse {
        res.status = 400;
        try res.json(.{ .@"error" = "missing_password" }, .{});
        return;
    };

    const email = try toInternalEmail(req.arena, username);

    var sess = app.users.login(email, password, null, req.header("user-agent")) catch |err| switch (err) {
        error.InvalidCredentials, error.AccountDisabled => {
            res.status = 401;
            try res.json(.{ .@"error" = "invalid_credentials" }, .{});
            return;
        },
        else => return err,
    };
    defer sess.deinit(app.users.allocator);

    const csrf_tok = try z_users.generateCsrfToken(req.arena, app.users.io, sess.session_id, &app.users.session_pepper);

    try res.setCookie("zs_session", sess.session_id, .{
        .path = "/",
        .max_age = 3600,
        .http_only = true,
        .secure = false, // solo para desarrollo local HTTP (127.0.0.1)
        .same_site = .lax,
    });
    try res.setCookie("zs_csrf", csrf_tok, .{
        .path = "/",
        .max_age = 3600,
        .http_only = false,
        .secure = false,
        .same_site = .lax,
    });

    try res.json(.{
        .ok = true,
        .expires_at = sess.expires_at,
    }, .{});
}

fn handleLogout(app: *App, req: *z_server.Request, res: *z_server.Response) !void {
    const extracted = z_users.selectSessionToken(req.header("authorization"), req.cookies().get("zs_session")) orelse {
        res.status = 401;
        try res.json(.{ .@"error" = "unauthorized" }, .{});
        return;
    };

    if (extracted.source == .cookie) {
        const csrf_cookie = req.cookies().get("zs_csrf") orelse "";
        const csrf_hdr = req.header("x-csrf-token") orelse "";
        if (!z_users.verifyCsrfToken(csrf_cookie, csrf_hdr, extracted.token, &app.users.session_pepper)) {
            res.status = 403;
            try res.json(.{ .@"error" = "csrf_invalid" }, .{});
            return;
        }
    }

    app.users.logout(extracted.token) catch |err| switch (err) {
        error.InvalidSession => {
            res.status = 401;
            try res.json(.{ .@"error" = "invalid_session" }, .{});
            return;
        },
        else => return err,
    };

    try res.setCookie("zs_session", "", .{ .path = "/", .max_age = 0, .http_only = true, .same_site = .lax });
    try res.setCookie("zs_csrf", "", .{ .path = "/", .max_age = 0, .http_only = false, .same_site = .lax });
    try res.json(.{ .revoked = true }, .{});
}

fn handleMe(app: *App, req: *z_server.Request, res: *z_server.Response) !void {
    const extracted = z_users.selectSessionToken(req.header("authorization"), req.cookies().get("zs_session")) orelse {
        res.status = 401;
        try res.json(.{ .@"error" = "unauthorized" }, .{});
        return;
    };

    var ctx = (try app.users.validateSession(extracted.token)) orelse {
        res.status = 401;
        try res.json(.{ .@"error" = "unauthorized" }, .{});
        return;
    };
    defer ctx.deinit(app.users.allocator);

    try res.json(.{
        .user_id = ctx.user_id,
        .username = toDisplayName(ctx.email),
    }, .{});
}

const index_html =
    \\<!doctype html>
    \\<html lang="es">
    \\<head>
    \\  <meta charset="utf-8">
    \\  <meta name="viewport" content="width=device-width, initial-scale=1">
    \\  <title>z-server · Login</title>
    \\  <style>
    \\    * { box-sizing: border-box; }
    \\    body {
    \\      margin: 0;
    \\      min-height: 100vh;
    \\      display: grid;
    \\      place-items: center;
    \\      font-family: system-ui, -apple-system, sans-serif;
    \\      background: #f5f5f5;
    \\      color: #111;
    \\    }
    \\    .card {
    \\      width: 100%;
    \\      max-width: 340px;
    \\      background: #fff;
    \\      padding: 24px;
    \\      border: 1px solid #e5e5e5;
    \\      border-radius: 8px;
    \\    }
    \\    h1 { margin: 0 0 16px; font-size: 1.5rem; }
    \\    label { display: block; font-size: 0.875rem; margin-bottom: 12px; }
    \\    input {
    \\      width: 100%;
    \\      margin-top: 4px;
    \\      padding: 8px 10px;
    \\      border: 1px solid #ccc;
    \\      border-radius: 6px;
    \\      font-size: 0.95rem;
    \\    }
    \\    button {
    \\      width: 100%;
    \\      padding: 10px;
    \\      border: 0;
    \\      border-radius: 6px;
    \\      background: #111;
    \\      color: #fff;
    \\      font-size: 0.95rem;
    \\      cursor: pointer;
    \\    }
    \\    button:hover { background: #333; }
    \\    .err { color: #b91c1c; font-size: 0.875rem; margin: 0 0 12px; min-height: 1.1em; }
    \\    .hidden { display: none; }
    \\  </style>
    \\</head>
    \\<body>
    \\  <main class="card">
    \\    <form id="login-form">
    \\      <h1>Login</h1>
    \\      <label>Usuario
    \\        <input id="username" name="username" autocomplete="username" required>
    \\      </label>
    \\      <label>Password
    \\        <input id="password" name="password" type="password" autocomplete="current-password" required>
    \\      </label>
    \\      <p id="err" class="err"></p>
    \\      <button type="submit">Entrar</button>
    \\    </form>
    \\    <section id="app" class="hidden">
    \\      <h1 id="greeting"></h1>
    \\      <button id="logout-btn" type="button">Salir</button>
    \\    </section>
    \\  </main>
    \\  <script>
    \\    const form = document.getElementById("login-form");
    \\    const appEl = document.getElementById("app");
    \\    const greeting = document.getElementById("greeting");
    \\    const errEl = document.getElementById("err");
    \\
    \\    function getCookie(name) {
    \\      const prefix = name + "=";
    \\      for (const part of document.cookie.split(";")) {
    \\        const trimmed = part.trim();
    \\        if (trimmed.startsWith(prefix)) return decodeURIComponent(trimmed.slice(prefix.length));
    \\      }
    \\      return "";
    \\    }
    \\
    \\    async function checkSession() {
    \\      const res = await fetch("/api/me", { credentials: "same-origin" });
    \\      if (!res.ok) return showLogin();
    \\      const data = await res.json();
    \\      greeting.textContent = "hello " + data.username;
    \\      form.classList.add("hidden");
    \\      appEl.classList.remove("hidden");
    \\    }
    \\
    \\    function showLogin() {
    \\      appEl.classList.add("hidden");
    \\      form.classList.remove("hidden");
    \\      errEl.textContent = "";
    \\    }
    \\
    \\    form.addEventListener("submit", async (e) => {
    \\      e.preventDefault();
    \\      errEl.textContent = "";
    \\      const username = document.getElementById("username").value;
    \\      const password = document.getElementById("password").value;
    \\      const res = await fetch("/api/login", {
    \\        method: "POST",
    \\        credentials: "same-origin",
    \\        headers: { "Content-Type": "application/json" },
    \\        body: JSON.stringify({ username, password })
    \\      });
    \\      if (!res.ok) {
    \\        errEl.textContent = "Credenciales inválidas";
    \\        return;
    \\      }
    \\      await checkSession();
    \\    });
    \\
    \\    document.getElementById("logout-btn").addEventListener("click", async () => {
    \\      await fetch("/api/logout", {
    \\        method: "POST",
    \\        credentials: "same-origin",
    \\        headers: { "X-CSRF-Token": getCookie("zs_csrf") }
    \\      });
    \\      showLogin();
    \\    });
    \\
    \\    checkSession();
    \\  </script>
    \\</body>
    \\</html>
;
