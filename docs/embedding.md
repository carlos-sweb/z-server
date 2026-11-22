# Embedding z-server as a Library

`z-server` is designed as a modular Zig toolkit. Instead of forcing consumers into an all-or-nothing framework, `z-server` provides 11 standalone modules that can be imported independently or combined together.

## Available Modules

| Module | Size Impact | C Dependencies | Purpose |
|---|---|---|---|
| `z_server` | ~332 KB | None (Pure Zig) | High-performance HTTP 1.1 core (routing, server, request/response) |
| `z_server_db` | +~1.2 MB | `sqlite3.c` | SQLite threadsafe connection pool with WAL and automatic migrations |
| `z_server_cache` | +~30 KB | `pogocache.c` | Ultra-fast in-memory sharded cache (cache-aside pattern) |
| `z_server_tls` | +~130 KB | `vendor/bearssl/*.c` | Hardened TLS 1.2 + mTLS terminator with zero runtime dependencies |
| `z_server_config` | +~85 KB | None (Pure Zig) | JSON configuration loader, schema validation, and env overrides |
| `z_server_auth` | +~30 KB | None (Pure Zig) | API key authentication with IP allowlists (HMAC-SHA256, timing-safe validation) |
| `z_server_jwt` | +~27 KB | None (Pure Zig) | JWT authentication (HS256, jti denylist, opaque refresh tokens) |
| `z_server_token` | +~10 KB | None (Pure Zig) | OAuth 2.0 Client Credentials & refresh endpoints with defensive rotation |
| `z_server_ratelimit` | +~15 KB | None (Pure Zig) | Token Bucket HTTP rate limiting with IETF headers |
| `z_server_metrics` | +~18 KB | None (Pure Zig) | Prometheus Text 0.0.4 metrics exposition with route wrapping |
| `z_server_users` | +~40 KB | None (Pure Zig) | Human user authentication (Argon2id password hashing + HMAC-SHA256 sessions) |

---

## 1. Adding z-server to build.zig.zon

In your downstream project's `build.zig.zon`:

```zig
.{
    .name = .my_app,
    .version = "0.1.0",
    .minimum_zig_version = "0.17.0",
    .dependencies = .{
        .z_server = .{
            // Via git URL:
            .url = "https://github.com/carlos-sweb/z-server/archive/refs/heads/main.tar.gz",
            // Or local path:
            // .path = "../path/to/z-server",
        },
    },
    .paths = .{""},
}
```

---

## 2. Configuring build.zig

Import only the modules your application requires:

```zig
const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.option(std.builtin.OptimizeMode, "optimize", "Optimization") orelse .fast;

    const z_server_dep = b.dependency("z_server", .{
        .target = target,
        .optimize = optimize,
    });

    const exe_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .strip = b.option(bool, "strip", "Strip debug symbols") orelse true,
    });

    // Import core HTTP:
    exe_mod.addImport("z_server", z_server_dep.module("z_server"));

    // Optional modules (import as needed):
    // exe_mod.addImport("z_server_db", z_server_dep.module("z_server_db"));
    // exe_mod.addImport("z_server_cache", z_server_dep.module("z_server_cache"));
    // exe_mod.addImport("z_server_tls", z_server_dep.module("z_server_tls"));
    // exe_mod.addImport("z_server_config", z_server_dep.module("z_server_config"));
    // exe_mod.addImport("z_server_auth", z_server_dep.module("z_server_auth"));
    // exe_mod.addImport("z_server_jwt", z_server_dep.module("z_server_jwt"));
    // exe_mod.addImport("z_server_token", z_server_dep.module("z_server_token"));

    const exe = b.addExecutable(.{
        .name = "my-app",
        .root_module = exe_mod,
    });
    b.installArtifact(exe);
}
```

---

## 3. Reference Implementations

Explore the standalone examples in `examples/` for complete, working projects:

### 1. `examples/hello-world` (Pure HTTP Core)
- **Binary Size:** ~332 KB.
- **Dependencies:** `z_server`.
- **Description:** Barebones HTTP service responding to `GET /`. Zero C dependencies.

### 2. `examples/hello-db` (HTTP + SQLite)
- **Binary Size:** ~1.5 MB.
- **Dependencies:** `z_server`, `z_server_db`.
- **Description:** Exposes SQLite database connections via a threadsafe connection pool (`z_server_db.Pool`).

### 3. `examples/hello-cache` (HTTP + Cache)
- **Binary Size:** ~360 KB.
- **Dependencies:** `z_server`, `z_server_cache`.
- **Description:** Demonstrates an in-memory counter using Pogocache with 512 shards.

### 4. `examples/hello-tls` (HTTP + TLS 1.2 Terminator)
- **Binary Size:** ~463 KB.
- **Dependencies:** `z_server`, `z_server_tls`.
- **Description:** Listens on HTTP `:9000` and proxies HTTPS `:9443` through native BearSSL TLS 1.2. Demonstrates `@embedFile` for zero-filesystem certificate deployment.

### 5. `examples/hello-config` (HTTP + JSON Config)
- **Binary Size:** ~417 KB.
- **Dependencies:** `z_server`, `z_server_config`.
- **Description:** Loads `config.json` with schema validation and applies environment variable overrides (e.g., `Z_SERVER_BIND`). Pure Zig without any C bindings.

### 6. `examples/hello-auth` (HTTP + Auth)
- **Binary Size:** ~1.6 MB.
- **Dependencies:** `z_server`, `z_server_auth`, `z_server_db`, `z_server_cache`.
- **Description:** Protects routes using API keys stored in SQLite with Pogocache in-memory caching and constant-time validation. Demonstrates `create-key` CLI.

### 7. `examples/hello-jwt` (HTTP + JWT + Auth)
- **Binary Size:** ~1.6 MB.
- **Dependencies:** `z_server`, `z_server_jwt`, `z_server_auth`, `z_server_db`, `z_server_cache`.
- **Description:** Implements the OAuth Client Credentials flow: clients authenticate with an API Key to obtain a short-lived HS256 JWT, which is verified against a SQLite/Pogocache-backed `jti` denylist on protected routes (`GET /whoami`).

### 8. `examples/hello-all` (Full Stack Integration)
- **Binary Size:** ~2.2 MB.
- **Dependencies:** `z_server`, `z_server_db`, `z_server_cache`, `z_server_tls`, `z_server_config`, `z_server_auth`, `z_server_jwt`.
- **Description:** Production-ready composition combining all seven modules. Implements dual API key and JWT authentication, cache-aside (`GET /items/:id`), health checks, TLS termination, and config loading.

---

## 4. Key Design Patterns

### Explicit I/O and Process Initialization
In accordance with Zig 0.17 conventions, `init.io` is passed explicitly from `main(init: std.process.Init)`:
```zig
pub fn main(init: std.process.Init) !void {
    var server = try z_server.Server.init(init.gpa, init.io, .{
        .bind = "127.0.0.1:9000",
        .routes = &.{ ... },
    });
    defer server.deinit();
    try server.serve();
}
```

### Handler State Sharing via ServerT
When handlers require application state (such as a database pool or cache), instantiate `z_server.ServerT`:
```zig
const App = struct {
    db: z_server_db.Pool,
    cache: z_server_cache.Cache,
};

var app = App{ .db = pool, .cache = cache };
var server = try z_server.ServerT(*App).init(init.gpa, init.io, .{
    .bind = "127.0.0.1:9000",
    .handler_ctx = &app,
    .routes = &.{
        .{ .method = .GET, .path = "/items/:id", .handler = handleGetItem },
    },
});
```

### Response Arena Allocation
Dynamic responses can be allocated directly in `res.arena`, which is automatically freed when the request completes:
```zig
fn handleGetItem(app: *App, req: *z_server.Request, res: *z_server.Response) !void {
    const json_str = try std.fmt.allocPrint(res.arena, "{{\"item\":\"demo\"}}", .{});
    res.content_type = .JSON;
    res.body = json_str;
}
```

---

## 5. Adding auth to your z_server consumer

To protect endpoints in a downstream consumer using `z_server_auth`:

```zig
const std = @import("std");
const z_server = @import("z_server");
const z_db = @import("z_server_db");
const z_cache = @import("z_server_cache");
const z_auth = @import("z_server_auth");

pub const App = struct {
    auth: ?*z_auth.Authenticator = null,
};

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;

    var pool = try z_db.Pool.init(gpa, io, .{ .path = "data/app.db", .pool_size = 4 });
    defer pool.deinit();

    var cache = try z_cache.Cache.init(gpa, 512);
    defer cache.deinit();

    const pepper = std.c.getenv("Z_SERVER_AUTH_PEPPER") orelse return error.MissingPepper;
    var auth = try z_auth.Authenticator.init(gpa, io, &pool, .{
        .pepper = std.mem.span(pepper),
        .cache = &cache,
        .cache_ttl_seconds = 10,
        .throttle_seconds = 60,
    });
    defer auth.deinit();

    var app = App{ .auth = &auth };
    var server = try z_server.ServerT(*App).initWithContext(gpa, io, .{
        .bind = "0.0.0.0:8080",
        .routes = &.{
            .{ .method = .GET, .path = "/health", .handler = health },
            .{ .method = .GET, .path = "/items", .handler = z_auth.wrap("items:read", listItems) },
        },
    }, &app);
    defer server.deinit();
    try server.serve();
}
```

The pepper secret must be supplied via the `Z_SERVER_AUTH_PEPPER` environment variable (e.g. `export Z_SERVER_AUTH_PEPPER=$(openssl rand -hex 32)`). Initial API keys can be provisioned programmatically using `auth.createKey(...)` or through the CLI `create-key` subcommand as demonstrated in `examples/hello-auth`.

---

## 6. Adding JWT auth to your z_server consumer

To issue and verify JSON Web Tokens in a downstream consumer using `z_server_jwt`:

```zig
const std = @import("std");
const z_server = @import("z_server");
const z_db = @import("z_server_db");
const z_cache = @import("z_server_cache");
const z_jwt = @import("z_server_jwt");

pub const App = struct {
    jwt: *z_jwt.Authenticator,
};

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;

    var pool = try z_db.Pool.init(gpa, io, .{ .path = "data/app.db", .pool_size = 4 });
    defer pool.deinit();

    var cache = try z_cache.Cache.init(gpa, 512);
    defer cache.deinit();

    const secret = std.c.getenv("Z_SERVER_JWT_SECRET") orelse return error.MissingSecret;
    var jwt = try z_jwt.Authenticator.init(gpa, io, &pool, .{
        .secret = std.mem.span(secret),
        .ttl_seconds = 900,
        .cache = &cache,
        .require_https = false,
    });
    defer jwt.deinit();

    var app = App{ .jwt = &jwt };
    var server = try z_server.ServerT(*App).initWithContext(gpa, io, .{
        .bind = "0.0.0.0:8080",
        .routes = &.{
            .{ .method = .GET, .path = "/health", .handler = health },
            .{ .method = .GET, .path = "/whoami", .handler = whoami },
        },
    }, &app);
    defer server.deinit();
    try server.serve();
}

fn whoami(app: *App, req: *z_server.Request, res: *z_server.Response) !void {
    res.content_type = .JSON;
    const auth_hdr = req.header("authorization") orelse {
        res.status = 401;
        try res.json(.{ .@"error" = "unauthorized" }, .{});
        return;
    };
    const token = std.mem.trim(u8, auth_hdr[7..], " ");
    const claims = (try app.jwt.validate(token, res.arena)) orelse {
        res.status = 401;
        try res.json(.{ .@"error" = "unauthorized" }, .{});
        return;
    };
    if (!claims.hasScope("read:whoami")) {
        res.status = 403;
        try res.json(.{ .@"error" = "insufficient permissions" }, .{});
        return;
    }
    try res.json(.{ .sub = claims.sub, .scope = claims.scope }, .{});
}
```

The signing secret must be supplied via the `Z_SERVER_JWT_SECRET` environment variable (minimum 256 bits / 32 bytes, e.g. `export Z_SERVER_JWT_SECRET=$(openssl rand -hex 32)`). See `examples/hello-jwt` for a complete runnable implementation of the OAuth Client Credentials exchange flow.

---

## 6. Using `z_server_token` for OAuth 2.0 Client Credentials & Refresh

To mount token exchange endpoints (`POST /auth/token` and `POST /auth/refresh`) that exchange API keys for short-lived JWT tokens and handle token refresh with automatic rate limiting and optional defensive rotation:

```zig
const z_token = @import("z_server_token");

// Initialize token endpoint
var token_endpoint = try z_token.TokenEndpoint.init(allocator, io, &auth, &jwt_auth, .{
    .endpoint_path = "/auth/token",
    .refresh_endpoint_path = "/auth/refresh",
    .rotate_refresh_on_refresh = true,
    .rate_limit_ip_per_min = 30,
    .rate_limit_key_per_min = 60,
    .ttl_seconds = 900,
    .cache = &cache,
});
defer token_endpoint.deinit();

// In HTTP handlers:
pub fn handleToken(app: *App, req: *httpz.Request, res: *httpz.Response) anyerror!void {
    return app.token_endpoint.handle(req, res);
}

pub fn handleRefresh(app: *App, req: *httpz.Request, res: *httpz.Response) anyerror!void {
    return app.token_endpoint.handleRefresh(req, res);
}
```

See [docs/oauth.md](file:///home/sweb/z-server/docs/oauth.md) for complete protocol specification, error codes, and curl examples.

---

## 7. Using `z_server_ratelimit` for Route Rate Limiting

To protect routes with Token Bucket rate limiting and standard IETF headers:

```zig
const z_ratelimit = @import("z_server_ratelimit");

// Apply rate limiting middleware to any route:
var server = try z_server.Server.init(allocator, io, .{
    .bind = "127.0.0.1:9000",
    .routes = &.{
        .{
            .method = .GET,
            .path = "/api/data",
            .handler = z_ratelimit.wrap(.{
                .capacity = 60,
                .window_seconds = 60,
                .by = .ip,
            }, handleData),
        },
    },
});
```

See [docs/ratelimit.md](file:///home/sweb/z-server/docs/ratelimit.md) for dimensions (`.ip`, `.api_key`, `.jwt_sub`, `.header`, `.global`, `.custom`), header details, and `examples/hello-ratelimit/` for a standalone runnable example.

---

## 8. Using `z_server_metrics` for Prometheus Observability

To expose Prometheus metrics on `GET /metrics` and observe HTTP endpoints:

```zig
const z_metrics = @import("z_server_metrics");

// Wrap route handlers with explicit pattern labels:
var server = try z_server.Server.init(allocator, io, .{
    .bind = "127.0.0.1:9000",
    .routes = &.{
        .{
            .method = .GET,
            .path = "/api/data",
            .handler = z_metrics.wrap("/api/data", handleData),
        },
        .{
            .method = .GET,
            .path = "/metrics",
            .handler = z_metrics.handleMetricsEndpoint,
        },
    },
});
```

See [docs/metrics.md](file:///home/sweb/z-server/docs/metrics.md) for the 11 core metrics, CIDR allowlist, and Prometheus configuration.
