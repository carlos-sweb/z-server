const std = @import("std");
const Io = std.Io;

pub const std_options: std.Options = .{
    .log_scope_levels = &.{
        .{ .scope = .websocket, .level = .err },
    },
};

const c = @import("c");
const httpz = @import("httpz");
const version = @import("version");
const z_server = @import("z_server");
pub const z_server_db = @import("z_server_db");

pub const Bind = z_server.Bind;
pub const parseBind = z_server.parseBind;

pub const pool = z_server_db;
pub const sqlite = z_server_db;
pub const items = @import("handlers/items.zig");
pub const z_server_cache = @import("z_server_cache");
pub const cache_mod = z_server_cache;
pub const config = @import("z_server_config");
pub const z_server_config = config;
pub const z_server_tls = @import("z_server_tls");
pub const z_server_auth = @import("z_server_auth");
pub const z_server_jwt = @import("z_server_jwt");
pub const z_server_token = @import("z_server_token");
pub const zargs = @import("zargs");
pub const z_server_metrics = @import("z_server_metrics");
pub const z_server_ratelimit = @import("z_server_ratelimit");
pub const z_server_users = @import("z_server_users");
pub const tls_pem = z_server_tls.pem;
pub const tls_context = z_server_tls.context;
pub const tls_server = z_server_tls.server;
const procstat = @import("procstat.zig");

const PORT: u16 = 8080;
const DB_PATH: [:0]const u8 = "data/app.db";
const MAX_BODY_SIZE: usize = 64 * 1024;

pub const CookieSameSite = enum {
    lax,
    strict,
    none,
};

pub const UsersCookieConfig = struct {
    cookie_enabled: bool = true,
    cookie_name: []const u8 = "zs_session",
    cookie_path: []const u8 = "/",
    cookie_domain: ?[]const u8 = null,
    cookie_secure: bool = true,
    cookie_same_site: CookieSameSite = .lax,
    csrf_enabled: bool = true,
    csrf_cookie_name: []const u8 = "zs_csrf",
    csrf_header_name: []const u8 = "x-csrf-token",
};

pub const App = struct {
    db: z_server_db.Pool,
    cache: cache_mod.Cache,
    auth: ?*z_server_auth.Authenticator = null,
    jwt_auth: ?*z_server_jwt.Authenticator = null,
    token_endpoint: ?*z_server_token.TokenEndpoint = null,
    users: ?*z_server_users.Users = null,
    limiter: ?*z_server_ratelimit.Limiter = null,
    users_cookie: UsersCookieConfig = .{},
    users_issue_jwt: bool = false,
    mfa_issuer: []const u8 = "z-server",
    webauthn_rp_id: []const u8 = "localhost",
    webauthn_origin: []const u8 = "https://localhost",
    metrics_registry: ?*z_server_metrics.Registry = null,
    metrics_allowed_cidrs: []const []const u8 = &.{},
    allocator: std.mem.Allocator,
    io: std.Io,
    handler_threads: u16,
    sqlite_pool: u16,
};

var server_instance: ?*z_server.ServerT(*App) = null;
var tls_server_instance: ?*tls_server.TlsServer = null;
var g_io: std.Io = undefined;
var g_env: *std.process.Environ.Map = undefined;

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    g_io = init.io;
    g_env = init.environ_map;

    // sqlite3_config must run before any sqlite3_open_v2.
    z_server_db.initLibrary();

    std.posix.sigaction(std.posix.SIG.INT, &.{
        .handler = .{ .handler = shutdown },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    }, null);
    std.posix.sigaction(std.posix.SIG.TERM, &.{
        .handler = .{ .handler = shutdown },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    }, null);

    var it = init.minimal.args.iterate();
    const args = try zargs.collectProcessArgs(gpa, &it);
    defer gpa.free(args);

    const root_cmd = zargs.Commands.Command{
        .name = "z-server",
        .help = "High-performance Zig HTTP/HTTPS server with API Keys and JWT authentication",
        .children = &.{
            .{
                .name = "issue-jwt",
                .help = "Issue a new JWT token and exit",
                .action = runIssueJwt,
            },
            .{
                .name = "create-key",
                .help = "Create a new API key and exit",
                .action = runCreateKey,
            },
            .{
                .name = "init-config",
                .help = "Generate a starter config.json file and exit",
                .action = runInitConfig,
            },
            .{
                .name = "revoke-jwt",
                .help = "Revoke a JWT token by jti and exit",
                .action = runRevokeJwt,
            },
            .{
                .name = "create-oauth-client",
                .help = "Register an OAuth 2.0 client (PKCE / Authorization Code) and exit",
                .action = runCreateOAuthClient,
            },
        },
        .action = runServer,
    };

    try zargs.Commands.dispatch(root_cmd, gpa, args);
}

fn printRootHelp() void {
    const usage =
        \\Usage: z-server [command] [options]
        \\
        \\High-performance Zig HTTP/HTTPS server with API Keys and JWT authentication.
        \\
        \\Commands:
        \\  issue-jwt                Issue a new JWT token and exit
        \\  create-key               Create a new API key and exit
        \\  init-config              Generate a starter config.json file and exit
        \\  revoke-jwt               Revoke a JWT token by jti and exit
        \\
        \\Options:
        \\  -c, --config <path>      Path to JSON configuration file
        \\  -h, --help               Display this help message and exit
        \\
        \\Environment variables:
        \\  Z_SERVER_CONFIG          Path to config file
        \\  Z_SERVER_AUTH_PEPPER     Secret pepper for API key HMAC (required if auth enabled)
        \\  Z_SERVER_JWT_SECRET      Secret key for HS256 JWT signing (required if jwt enabled)
        \\  Z_SERVER_BIND            Server listen address (e.g. 0.0.0.0:8080)
        \\
    ;
    _ = std.c.write(1, usage.ptr, usage.len);
}

fn printIssueJwtHelp() void {
    const usage =
        \\Usage: z-server issue-jwt [options]
        \\
        \\Issue a signed JWT token (HS256) and output it to stdout.
        \\
        \\Options:
        \\  --sub <subject>          Subject claim (default: admin)
        \\  -s, --scopes <scopes>    Space or comma-separated scopes (default: *)
        \\  --ttl <seconds>          Token time-to-live in seconds (default: 900)
        \\  -c, --config <path>      Path to JSON configuration file
        \\  -h, --help               Display this help message and exit
        \\
        \\Environment variables:
        \\  Z_SERVER_JWT_SECRET      Secret key for HS256 signing (required)
        \\
    ;
    _ = std.c.write(1, usage.ptr, usage.len);
}

fn printCreateKeyHelp() void {
    const usage =
        \\Usage: z-server create-key [options]
        \\
        \\Create a new API key and output the plaintext key to stdout.
        \\
        \\Options:
        \\  -n, --name <name>        User ID or name for the key (default: admin)
        \\  -s, --scopes <scopes>    Space or comma-separated scopes (default: *)
        \\      --ip-allowlist <ips> Comma-separated allowed IPs or CIDR blocks
        \\  -c, --config <path>      Path to JSON configuration file
        \\  -h, --help               Display this help message and exit
        \\
        \\Environment variables:
        \\  Z_SERVER_AUTH_PEPPER     Secret pepper for HMAC-SHA256 (required)
        \\
    ;
    _ = std.c.write(1, usage.ptr, usage.len);
}

fn printInitConfigHelp() void {
    const usage =
        \\Usage: z-server init-config [options]
        \\
        \\Generate a starter config.json file.
        \\
        \\Options:
        \\  -o, --output <path>      Output file path (default: config.json)
        \\  -f, --force              Overwrite existing file without prompting
        \\  -h, --help               Display this help message and exit
        \\
    ;
    _ = std.c.write(1, usage.ptr, usage.len);
}

fn runIssueJwt(allocator: std.mem.Allocator, args: []const [:0]const u8) anyerror!void {
    var sub: []const u8 = "admin";
    var scopes: []const u8 = "*";
    var ttl: u32 = 900;
    var config_path: ?[]const u8 = g_env.get("Z_SERVER_CONFIG");

    const specs = &[_]zargs.Simple.OptionSpec{
        .{ .long = "sub", .kind = .value },
        .{ .short = 's', .long = "scopes", .kind = .value },
        .{ .long = "ttl", .kind = .value },
        .{ .short = 'c', .long = "config", .kind = .value },
        .{ .short = 'h', .long = "help", .kind = .flag },
    };

    var parser = zargs.Simple.Parser.init(args, specs);
    while (true) {
        const tok = parser.next();
        switch (tok) {
            .end => break,
        .flag => |f| {
            if (f.short == 'h' or (f.long != null and std.mem.eql(u8, f.long.?, "help"))) {
                printIssueJwtHelp();
                std.process.exit(0);
            }
        },
        .option => |o| {
            if (o.long != null and std.mem.eql(u8, o.long.?, "sub")) {
                sub = o.value;
            } else if ((o.short != null and o.short.? == 's') or (o.long != null and std.mem.eql(u8, o.long.?, "scopes"))) {
                scopes = o.value;
            } else if (o.long != null and std.mem.eql(u8, o.long.?, "ttl")) {
                ttl = std.fmt.parseInt(u32, o.value, 10) catch {
                    std.log.err("invalid --ttl value: {s}", .{o.value});
                    std.process.exit(1);
                };
            } else if ((o.short != null and o.short.? == 'c') or (o.long != null and std.mem.eql(u8, o.long.?, "config"))) {
                config_path = o.value;
            }
        },
        .unknown_option => |u| {
            if (u.long) |l| std.log.err("unknown option --{s}", .{l}) else if (u.short) |s| std.log.err("unknown option -{c}", .{s});
            std.process.exit(1);
        },
        .missing_value => |m| {
            if (m.long) |l| std.log.err("option --{s} requires a value", .{l}) else if (m.short) |s| std.log.err("option -{c} requires a value", .{s});
            std.process.exit(1);
        },
        .unexpected_value => |u| {
            if (u.long) |l| std.log.err("option --{s} does not take a value", .{l});
            std.process.exit(1);
        },
        .positional => |p| {
            std.log.err("unexpected argument '{s}'", .{p});
            std.process.exit(1);
        },
        }
    }

    var cfg: config.Config = blk: {
        if (config_path) |cp| {
            break :blk config.load(allocator, cp) catch |err| {
                std.log.err("failed to load config file '{s}': {s}", .{ cp, @errorName(err) });
                std.process.exit(1);
            };
        } else {
            break :blk config.Config{};
        }
    };
    defer cfg.deinit();

    cfg.applyEnvOverrides(g_env) catch |err| {
        std.log.err("failed to apply env overrides: {s}", .{@errorName(err)});
        std.process.exit(1);
    };

    const secret_val = blk: {
        if (std.c.getenv("Z_SERVER_JWT_SECRET")) |ptr| {
            const s = std.mem.span(ptr);
            if (s.len >= 32) break :blk s;
        }
        std.log.err("missing or invalid Z_SERVER_JWT_SECRET (must be at least 32 bytes / 256 bits)", .{});
        std.process.exit(1);
    };

    var pool_db = z_server_db.Pool.init(allocator, g_io, .{
        .path = cfg.sqlite.path,
        .pool_size = 2,
    }) catch |err| {
        std.log.err("failed to open database: {s}", .{@errorName(err)});
        std.process.exit(1);
    };
    defer pool_db.deinit();

    var authenticator = z_server_jwt.Authenticator.init(allocator, g_io, &pool_db, .{
        .secret = secret_val,
        .ttl_seconds = ttl,
    }) catch |err| {
        std.log.err("failed to initialize JWT authenticator: {s}", .{@errorName(err)});
        std.process.exit(1);
    };
    defer authenticator.deinit();

    const token = authenticator.issue(allocator, sub, scopes, ttl) catch |err| {
        std.log.err("failed to issue JWT token: {s}", .{@errorName(err)});
        std.process.exit(1);
    };
    defer allocator.free(token);

    var out_buf: [4096]u8 = undefined;
    var f_writer: Io.File.Writer = .init(.stdout(), g_io, &out_buf);
    const out = &f_writer.interface;
    try out.print("{s}\n", .{token});
    try out.flush();
}

fn runCreateKey(allocator: std.mem.Allocator, args: []const [:0]const u8) anyerror!void {
    var key_name: []const u8 = "admin";
    var key_scopes: []const u8 = "*";
    var ip_allowlist: ?[]const u8 = null;
    var config_path: ?[]const u8 = g_env.get("Z_SERVER_CONFIG");

    const specs = &[_]zargs.Simple.OptionSpec{
        .{ .short = 'n', .long = "name", .kind = .value },
        .{ .short = 's', .long = "scopes", .kind = .value },
        .{ .long = "ip-allowlist", .kind = .value },
        .{ .short = 'c', .long = "config", .kind = .value },
        .{ .short = 'h', .long = "help", .kind = .flag },
    };

    var parser = zargs.Simple.Parser.init(args, specs);
    while (true) {
        const tok = parser.next();
        switch (tok) {
            .end => break,
        .flag => |f| {
            if (f.short == 'h' or (f.long != null and std.mem.eql(u8, f.long.?, "help"))) {
                printCreateKeyHelp();
                std.process.exit(0);
            }
        },
        .option => |o| {
            if ((o.short != null and o.short.? == 'n') or (o.long != null and std.mem.eql(u8, o.long.?, "name"))) {
                key_name = o.value;
            } else if ((o.short != null and o.short.? == 's') or (o.long != null and std.mem.eql(u8, o.long.?, "scopes"))) {
                key_scopes = o.value;
            } else if (o.long != null and std.mem.eql(u8, o.long.?, "ip-allowlist")) {
                ip_allowlist = o.value;
            } else if ((o.short != null and o.short.? == 'c') or (o.long != null and std.mem.eql(u8, o.long.?, "config"))) {
                config_path = o.value;
            }
        },
        .unknown_option => |u| {
            if (u.long) |l| std.log.err("unknown option --{s}", .{l}) else if (u.short) |s| std.log.err("unknown option -{c}", .{s});
            std.process.exit(1);
        },
        .missing_value => |m| {
            if (m.long) |l| std.log.err("option --{s} requires a value", .{l}) else if (m.short) |s| std.log.err("option -{c} requires a value", .{s});
            std.process.exit(1);
        },
        .unexpected_value => |u| {
            if (u.long) |l| std.log.err("option --{s} does not take a value", .{l});
            std.process.exit(1);
        },
        .positional => |p| {
            std.log.err("unexpected argument '{s}'", .{p});
            std.process.exit(1);
        },
        }
    }

    if (ip_allowlist) |al| {
        var it = std.mem.splitScalar(u8, al, ',');
        var count: usize = 0;
        while (it.next()) |item| {
            const trimmed = std.mem.trim(u8, item, " \t\r\n");
            if (trimmed.len > 0) {
                count += 1;
                if (!z_server_auth.isValidCidrOrIp(trimmed)) {
                    std.log.err("invalid IP or CIDR in --ip-allowlist: '{s}'", .{trimmed});
                    std.process.exit(1);
                }
            }
        }
        if (count == 0) {
            std.log.err("--ip-allowlist cannot be empty", .{});
            std.process.exit(1);
        }
    }

    var cfg: config.Config = blk: {
        if (config_path) |cp| {
            break :blk config.load(allocator, cp) catch |err| {
                std.log.err("failed to load config file '{s}': {s}", .{ cp, @errorName(err) });
                std.process.exit(1);
            };
        } else {
            break :blk config.Config{};
        }
    };
    defer cfg.deinit();

    cfg.applyEnvOverrides(g_env) catch |err| {
        std.log.err("failed to apply env overrides: {s}", .{@errorName(err)});
        std.process.exit(1);
    };

    var pool_db = z_server_db.Pool.init(allocator, g_io, .{
        .path = cfg.sqlite.path,
        .pool_size = 2,
    }) catch |err| {
        std.log.err("failed to open database: {s}", .{@errorName(err)});
        std.process.exit(1);
    };
    defer pool_db.deinit();

    const pepper_val = cfg.auth.pepper orelse blk: {
        if (std.c.getenv("Z_SERVER_AUTH_PEPPER")) |ptr| {
            break :blk std.mem.span(ptr);
        }
        std.log.err("missing Z_SERVER_AUTH_PEPPER env var", .{});
        std.process.exit(1);
    };

    var authenticator = z_server_auth.Authenticator.init(allocator, g_io, &pool_db, .{
        .pepper = pepper_val,
    }) catch |err| {
        std.log.err("failed to initialize authenticator: {s}", .{@errorName(err)});
        std.process.exit(1);
    };
    defer authenticator.deinit();

    const new_key = authenticator.createKey(.{
        .user_id = key_name,
        .scopes = key_scopes,
        .env = .live,
        .ip_allowlist = ip_allowlist,
    }) catch |err| {
        std.log.err("failed to create key: {s}", .{@errorName(err)});
        std.process.exit(1);
    };

    var out_buf: [256]u8 = undefined;
    var f_writer: Io.File.Writer = .init(.stdout(), g_io, &out_buf);
    const out = &f_writer.interface;
    try out.print("{s}\n", .{new_key.plaintext()});
    try out.flush();
}

fn runInitConfig(allocator: std.mem.Allocator, args: []const [:0]const u8) anyerror!void {
    _ = allocator;
    var output_path: []const u8 = "config.json";
    var force = false;

    const specs = &[_]zargs.Simple.OptionSpec{
        .{ .short = 'o', .long = "output", .kind = .value },
        .{ .short = 'f', .long = "force", .kind = .flag },
        .{ .short = 'h', .long = "help", .kind = .flag },
    };

    var parser = zargs.Simple.Parser.init(args, specs);
    while (true) {
        const tok = parser.next();
        switch (tok) {
            .end => break,
        .flag => |f| {
            if (f.short == 'h' or (f.long != null and std.mem.eql(u8, f.long.?, "help"))) {
                printInitConfigHelp();
                std.process.exit(0);
            } else if (f.short == 'f' or (f.long != null and std.mem.eql(u8, f.long.?, "force"))) {
                force = true;
            }
        },
        .option => |o| {
            if ((o.short != null and o.short.? == 'o') or (o.long != null and std.mem.eql(u8, o.long.?, "output"))) {
                output_path = o.value;
            }
        },
        .unknown_option => |u| {
            if (u.long) |l| std.log.err("unknown option --{s}", .{l}) else if (u.short) |s| std.log.err("unknown option -{c}", .{s});
            std.process.exit(1);
        },
        .missing_value => |m| {
            if (m.long) |l| std.log.err("option --{s} requires a value", .{l}) else if (m.short) |s| std.log.err("option -{c} requires a value", .{s});
            std.process.exit(1);
        },
        .unexpected_value => |u| {
            if (u.long) |l| std.log.err("option --{s} does not take a value", .{l});
            std.process.exit(1);
        },
        .positional => |p| {
            std.log.err("unexpected argument '{s}'", .{p});
            std.process.exit(1);
        },
        }
    }

    const config_template =
        \\{
        \\  "$schema_version": 2,
        \\  "server": {
        \\    "bind": "127.0.0.1:8080",
        \\    "handler_threads": 4,
        \\    "max_body_size": 65536
        \\  },
        \\  "sqlite": {
        \\    "path": "data/app.db",
        \\    "pool_size": 4,
        \\    "synchronous": "NORMAL",
        \\    "busy_timeout_ms": 5000
        \\  },
        \\  "cache": {
        \\    "nshards": 256,
        \\    "default_ttl_s": 60,
        \\    "max_value_bytes": 32768
        \\  },
        \\  "tls": {
        \\    "enabled": false,
        \\    "bind": "0.0.0.0:8443",
        \\    "cert_path": null,
        \\    "key_path": null
        \\  },
        \\  "auth": {
        \\    "enabled": true,
        \\    "require_https": false
        \\  },
        \\  "jwt": {
        \\    "enabled": true,
        \\    "ttl_seconds": 900,
        \\    "require_https": false,
        \\    "denylist_cache_ttl_seconds": 5
        \\  },
        \\  "token": {
        \\    "enabled": false,
        \\    "endpoint_path": "/auth/token",
        \\    "rate_limit_ip_per_min": 30,
        \\    "rate_limit_key_per_min": 60
        \\  },
        \\  "logging": {
        \\    "level": "info"
        \\  }
        \\}
        \\
    ;

    var path_buf: [4096:0]u8 = undefined;
    if (output_path.len >= path_buf.len) {
        std.log.err("output path too long", .{});
        std.process.exit(1);
    }
    @memcpy(path_buf[0..output_path.len], output_path);
    path_buf[output_path.len] = 0;

    const flags: std.posix.O = if (force)
        .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }
    else
        .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true };

    const fd = std.posix.openatZ(std.posix.AT.FDCWD, &path_buf, flags, 0o644) catch |err| {
        if (err == error.PathAlreadyExists) {
            std.log.err("file '{s}' already exists (use --force to overwrite)", .{output_path});
        } else {
            std.log.err("failed to create file '{s}': {s}", .{ output_path, @errorName(err) });
        }
        std.process.exit(1);
    };
    defer _ = std.os.linux.close(fd);

    const written = std.c.write(fd, config_template.ptr, config_template.len);
    if (written < 0) {
        std.log.err("failed to write to '{s}'", .{output_path});
        std.process.exit(1);
    }

    var out_buf: [256]u8 = undefined;
    var f_writer: Io.File.Writer = .init(.stdout(), g_io, &out_buf);
    const out = &f_writer.interface;
    try out.print("Initialized configuration file at {s}\n", .{output_path});
    try out.flush();
}

fn printRevokeJwtHelp() void {
    const usage =
        \\Usage: z-server revoke-jwt <jti> [options]
        \\
        \\Revoke a JWT token by jti (JWT ID) and exit.
        \\
        \\Arguments:
        \\  <jti>                    JWT ID (UUID) to revoke
        \\
        \\Options:
        \\  --jti <jti>              JWT ID (alternative to positional argument)
        \\  -c, --config <path>      Path to JSON configuration file
        \\  -h, --help               Display this help message and exit
        \\
        \\Environment variables:
        \\  Z_SERVER_JWT_SECRET      Secret key for HS256 signing (required)
        \\  Z_SERVER_CONFIG          Path to config file
        \\
    ;
    _ = std.c.write(1, usage.ptr, usage.len);
}

fn runCreateOAuthClient(allocator: std.mem.Allocator, args: []const [:0]const u8) anyerror!void {
    var name: ?[]const u8 = null;
    var redirect_uris_raw: ?[]const u8 = null;
    var scopes: []const u8 = "items:read";
    var is_public = true;
    var is_trusted = false;
    var config_path: ?[]const u8 = g_env.get("Z_SERVER_CONFIG");

    const specs = &[_]zargs.Simple.OptionSpec{
        .{ .short = 'n', .long = "name", .kind = .value },
        .{ .long = "redirect-uri", .kind = .value },
        .{ .short = 's', .long = "scopes", .kind = .value },
        .{ .long = "confidential", .kind = .flag },
        .{ .long = "trusted", .kind = .flag },
        .{ .short = 'c', .long = "config", .kind = .value },
        .{ .short = 'h', .long = "help", .kind = .flag },
    };

    var parser = zargs.Simple.Parser.init(args, specs);
    while (true) {
        const tok = parser.next();
        switch (tok) {
            .end => break,
            .flag => |f| {
                if (f.short == 'h' or (f.long != null and std.mem.eql(u8, f.long.?, "help"))) {
                    const msg = "Usage: z-server create-oauth-client --name <name> --redirect-uri <uri1,uri2> [--scopes <scopes>] [--confidential] [--trusted] [-c <config>]\n";
                    _ = std.c.write(1, msg.ptr, msg.len);
                    std.process.exit(0);
                } else if (f.long != null and std.mem.eql(u8, f.long.?, "confidential")) {
                    is_public = false;
                } else if (f.long != null and std.mem.eql(u8, f.long.?, "trusted")) {
                    is_trusted = true;
                }
            },
            .option => |o| {
                if ((o.short != null and o.short.? == 'n') or (o.long != null and std.mem.eql(u8, o.long.?, "name"))) {
                    name = o.value;
                } else if (o.long != null and std.mem.eql(u8, o.long.?, "redirect-uri")) {
                    redirect_uris_raw = o.value;
                } else if ((o.short != null and o.short.? == 's') or (o.long != null and std.mem.eql(u8, o.long.?, "scopes"))) {
                    scopes = o.value;
                } else if ((o.short != null and o.short.? == 'c') or (o.long != null and std.mem.eql(u8, o.long.?, "config"))) {
                    config_path = o.value;
                }
            },
            else => {
                std.log.err("invalid arguments for create-oauth-client", .{});
                std.process.exit(1);
            },
        }
    }

    const client_name = name orelse {
        std.log.err("--name is required", .{});
        std.process.exit(1);
    };
    const uris_raw = redirect_uris_raw orelse {
        std.log.err("--redirect-uri is required", .{});
        std.process.exit(1);
    };
    const jwt_secret = g_env.get("Z_SERVER_JWT_SECRET") orelse {
        std.log.err("Z_SERVER_JWT_SECRET is required", .{});
        std.process.exit(1);
    };

    var cfg: config.Config = blk: {
        if (config_path) |cp| {
            break :blk try config.load(allocator, cp);
        } else {
            break :blk config.Config{};
        }
    };
    defer cfg.deinit();

    const db_path_z = try allocator.dupeSentinel(u8, cfg.sqlite.path, 0);
    defer allocator.free(db_path_z);

    var db_pool = try z_server_db.Pool.init(allocator, g_io, .{ .path = db_path_z, .pool_size = 2 });
    defer db_pool.deinit();

    var jwt_auth = try z_server_jwt.Authenticator.init(allocator, g_io, &db_pool, .{ .secret = jwt_secret });
    defer jwt_auth.deinit();
    try z_server_token.auth_code.initSchema(&db_pool);

    var uri_list: std.ArrayListUnmanaged([]const u8) = .empty;
    defer uri_list.deinit(allocator);
    var it = std.mem.splitScalar(u8, uris_raw, ',');
    while (it.next()) |u| {
        const t = std.mem.trim(u8, u, " \t\r\n");
        if (t.len > 0) try uri_list.append(allocator, t);
    }

    const created = try z_server_token.auth_code.createClient(allocator, g_io, &db_pool, &jwt_auth.primary_key, .{
        .name = client_name,
        .redirect_uris = uri_list.items,
        .allowed_scopes = scopes,
        .is_public = is_public,
        .is_trusted = is_trusted,
    });
    defer allocator.free(created.client_id);
    defer if (created.client_secret) |s| allocator.free(s);

    var out_buf: [1024]u8 = undefined;
    var out_w: Io.File.Writer = .init(.stdout(), g_io, &out_buf);
    const out = &out_w.interface;
    try out.print("client_id={s}\n", .{created.client_id});
    if (created.client_secret) |s| {
        try out.print("client_secret={s}\n", .{s});
    }
    try out.flush();
}

fn runRevokeJwt(allocator: std.mem.Allocator, args: []const [:0]const u8) anyerror!void {
    var jti: ?[]const u8 = null;
    var config_path: ?[]const u8 = g_env.get("Z_SERVER_CONFIG");

    const specs = &[_]zargs.Simple.OptionSpec{
        .{ .short = 'c', .long = "config", .kind = .value },
        .{ .long = "jti", .kind = .value },
        .{ .short = 'h', .long = "help", .kind = .flag },
    };

    var parser = zargs.Simple.Parser.init(args, specs);
    while (true) {
        const tok = parser.next();
        switch (tok) {
            .end => break,
            .flag => |f| {
                if (f.short == 'h' or (f.long != null and std.mem.eql(u8, f.long.?, "help"))) {
                    printRevokeJwtHelp();
                    std.process.exit(0);
                }
            },
            .option => |o| {
                if ((o.short != null and o.short.? == 'c') or (o.long != null and std.mem.eql(u8, o.long.?, "config"))) {
                    config_path = o.value;
                } else if (o.long != null and std.mem.eql(u8, o.long.?, "jti")) {
                    jti = o.value;
                }
            },
            .positional => |p| {
                if (jti == null) {
                    jti = p;
                } else {
                    std.log.err("unexpected argument '{s}'", .{p});
                    std.process.exit(1);
                }
            },
            .unknown_option => |u| {
                if (u.long) |l| std.log.err("unknown option --{s}", .{l}) else if (u.short) |s| std.log.err("unknown option -{c}", .{s});
                std.process.exit(1);
            },
            .missing_value => |m| {
                if (m.long) |l| std.log.err("option --{s} requires a value", .{l}) else if (m.short) |s| std.log.err("option -{c} requires a value", .{s});
                std.process.exit(1);
            },
            .unexpected_value => |u| {
                if (u.long) |l| std.log.err("option --{s} does not take a value", .{l});
                std.process.exit(1);
            },
        }
    }

    const jti_val = jti orelse {
        std.log.err("missing required jti argument. Run 'z-server revoke-jwt --help' for usage.", .{});
        std.process.exit(1);
    };

    var cfg: config.Config = blk: {
        if (config_path) |cp| {
            break :blk config.load(allocator, cp) catch |err| {
                std.log.err("failed to load config file '{s}': {s}", .{ cp, @errorName(err) });
                std.process.exit(1);
            };
        } else {
            break :blk config.Config{};
        }
    };
    defer cfg.deinit();

    cfg.applyEnvOverrides(g_env) catch |err| {
        std.log.err("failed to apply env overrides: {s}", .{@errorName(err)});
        std.process.exit(1);
    };

    const secret_val = blk: {
        if (std.c.getenv("Z_SERVER_JWT_SECRET")) |ptr| {
            const s = std.mem.span(ptr);
            if (s.len >= 32) break :blk s;
        }
        std.log.err("missing or invalid Z_SERVER_JWT_SECRET env var (must be at least 32 bytes / 256 bits)", .{});
        std.process.exit(1);
    };

    var db_pool = z_server_db.Pool.init(allocator, g_io, .{
        .path = cfg.sqlite.path,
        .pool_size = 2,
    }) catch |err| {
        std.log.err("failed to initialize db pool: {s}", .{@errorName(err)});
        std.process.exit(1);
    };
    defer db_pool.deinit();

    var cache = cache_mod.Cache.init(allocator, 16) catch |err| {
        std.log.err("failed to initialize cache: {s}", .{@errorName(err)});
        std.process.exit(1);
    };
    defer cache.deinit();

    var jwt_authenticator = z_server_jwt.Authenticator.init(allocator, g_io, &db_pool, .{
        .secret = secret_val,
        .ttl_seconds = cfg.jwt.ttl_seconds,
        .cache = &cache,
        .denylist_cache_ttl_seconds = cfg.jwt.denylist_cache_ttl_seconds,
        .require_https = false,
    }) catch |err| {
        std.log.err("failed to initialize JWT Authenticator: {s}", .{@errorName(err)});
        std.process.exit(1);
    };
    defer jwt_authenticator.deinit();

    const now = z_server_jwt.impl.getUnixTimestamp();
    const exp = now + 365 * 86400;

    jwt_authenticator.revoke(jti_val, exp) catch |err| {
        std.log.err("failed to revoke jti '{s}': {s}", .{ jti_val, @errorName(err) });
        std.process.exit(1);
    };

    var out_buf: [256]u8 = undefined;
    var f_writer: Io.File.Writer = .init(.stdout(), g_io, &out_buf);
    const out = &f_writer.interface;
    try out.print("revoked jti: {s}\n", .{jti_val});
    try out.flush();
}

fn runServer(allocator: std.mem.Allocator, args: []const [:0]const u8) anyerror!void {
    var config_path: ?[]const u8 = g_env.get("Z_SERVER_CONFIG");

    const specs = &[_]zargs.Simple.OptionSpec{
        .{ .short = 'c', .long = "config", .kind = .value },
        .{ .short = 'h', .long = "help", .kind = .flag },
    };

    var parser = zargs.Simple.Parser.init(args, specs);
    while (true) {
        const tok = parser.next();
        switch (tok) {
            .end => break,
        .flag => |f| {
            if (f.short == 'h' or (f.long != null and std.mem.eql(u8, f.long.?, "help"))) {
                printRootHelp();
                std.process.exit(0);
            }
        },
        .option => |o| {
            if ((o.short != null and o.short.? == 'c') or (o.long != null and std.mem.eql(u8, o.long.?, "config"))) {
                config_path = o.value;
            }
        },
        .unknown_option => |u| {
            if (u.long) |l| std.log.err("unknown option --{s}", .{l}) else if (u.short) |s| std.log.err("unknown option -{c}", .{s});
            std.process.exit(1);
        },
        .missing_value => |m| {
            if (m.long) |l| std.log.err("option --{s} requires a value", .{l}) else if (m.short) |s| std.log.err("option -{c} requires a value", .{s});
            std.process.exit(1);
        },
        .unexpected_value => |u| {
            if (u.long) |l| std.log.err("option --{s} does not take a value", .{l});
            std.process.exit(1);
        },
        .positional => |p| {
            std.log.err("unknown command or argument '{s}'. Run 'z-server --help' for usage.", .{p});
            std.process.exit(1);
        },
        }
    }

    var cfg: config.Config = blk: {
        if (config_path) |cp| {
            break :blk config.load(allocator, cp) catch |err| {
                std.log.err("failed to load config file '{s}': {s}", .{ cp, @errorName(err) });
                std.process.exit(1);
            };
        } else {
            break :blk config.Config{};
        }
    };
    defer cfg.deinit();

    cfg.applyEnvOverrides(g_env) catch |err| {
        std.log.err("failed to apply env overrides: {s}", .{@errorName(err)});
        std.process.exit(1);
    };

    cfg.validate() catch |err| {
        std.log.err("config validation failed: {s}", .{@errorName(err)});
        std.process.exit(1);
    };

    const thread_pool_count: u16 = if (cfg.server.handler_threads) |t| t else handlerThreadCount(null);
    const sqlite_pool_count: u16 = if (cfg.sqlite.pool_size) |p| p else sqlitePoolSize(null, thread_pool_count);

    const bind = parseBind(cfg.server.bind) catch {
        std.log.err("invalid bind address (want 127.0.0.1:PORT or 0.0.0.0:PORT): {s}", .{cfg.server.bind});
        std.process.exit(2);
    };

    const synch_c = try allocator.dupeSentinel(u8, cfg.sqlite.synchronous, 0);
    defer allocator.free(synch_c);
    _ = c.setenv("Z_SERVER_SQLITE_SYNCHRONOUS", synch_c, 1);

    var app = App{
        .db = try z_server_db.Pool.init(allocator, g_io, .{
            .path = cfg.sqlite.path,
            .pool_size = sqlite_pool_count,
        }),
        .cache = try cache_mod.Cache.init(allocator, cfg.cache.nshards),
        .allocator = allocator,
        .io = g_io,
        .handler_threads = thread_pool_count,
        .sqlite_pool = sqlite_pool_count,
    };

    var trusted_proxies_to_free: ?[]const u8 = null;
    defer if (trusted_proxies_to_free) |p| allocator.free(p);
    var trusted_proxies_str: ?[]const u8 = null;
    if (std.c.getenv("Z_SERVER_TRUSTED_PROXIES")) |ptr| {
        trusted_proxies_str = std.mem.span(ptr);
    } else if (cfg.auth.trusted_proxies.len > 0) {
        trusted_proxies_to_free = try std.mem.join(allocator, ",", cfg.auth.trusted_proxies);
        trusted_proxies_str = trusted_proxies_to_free;
    }

    var authenticator: ?z_server_auth.Authenticator = null;
    if (cfg.auth.enabled) {
        const pepper_val = cfg.auth.pepper orelse blk: {
            if (std.c.getenv("Z_SERVER_AUTH_PEPPER")) |ptr| {
                break :blk std.mem.span(ptr);
            }
            std.log.err("missing Z_SERVER_AUTH_PEPPER env var", .{});
            std.process.exit(1);
        };
        authenticator = z_server_auth.Authenticator.init(allocator, g_io, &app.db, .{
            .pepper = pepper_val,
            .cache = &app.cache,
            .require_https = cfg.auth.require_https and cfg.tls.enabled,
            .trusted_proxies = trusted_proxies_str,
        }) catch |err| {
            std.log.err("failed to initialize Authenticator: {s}", .{@errorName(err)});
            std.process.exit(1);
        };
    }
    defer {
        if (authenticator) |*a| a.deinit();
    }
    app.auth = if (authenticator) |*a| a else null;

    var jwt_authenticator: ?z_server_jwt.Authenticator = null;
    if (cfg.jwt.enabled) {
        const secret_val = blk: {
            if (std.c.getenv("Z_SERVER_JWT_SECRET")) |ptr| {
                const s = std.mem.span(ptr);
                if (s.len >= 32) break :blk s;
            }
            std.log.err("missing or invalid Z_SERVER_JWT_SECRET (must be at least 32 bytes / 256 bits)", .{});
            std.process.exit(1);
        };
        const sec_secret_val = blk: {
            if (std.c.getenv("Z_SERVER_JWT_SECRET_SECONDARY")) |ptr| {
                const s = std.mem.span(ptr);
                if (s.len >= 32) break :blk s;
            }
            break :blk null;
        };
        const jwt_alg = z_server_jwt.Algorithm.fromStr(cfg.jwt.algorithm) orelse .HS256;
        jwt_authenticator = z_server_jwt.Authenticator.init(allocator, g_io, &app.db, .{
            .secret = secret_val,
            .secondary_secret = sec_secret_val,
            .ttl_seconds = cfg.jwt.ttl_seconds,
            .cache = &app.cache,
            .denylist_cache_ttl_seconds = cfg.jwt.denylist_cache_ttl_seconds,
            .require_https = cfg.jwt.require_https and cfg.tls.enabled,
            .algorithm = jwt_alg,
            .kid = cfg.jwt.kid,
        }) catch |err| {
            std.log.err("failed to initialize JWT Authenticator: {s}", .{@errorName(err)});
            std.process.exit(1);
        };
    }
    defer {
        if (jwt_authenticator) |*j| j.deinit();
    }
    app.jwt_auth = if (jwt_authenticator) |*j| j else null;

    var token_endpoint_instance: ?z_server_token.TokenEndpoint = null;
    if (cfg.token.enabled) {
        if (authenticator != null and jwt_authenticator != null) {
            token_endpoint_instance = try z_server_token.TokenEndpoint.init(allocator, g_io, &authenticator.?, &jwt_authenticator.?, .{
                .endpoint_path = cfg.token.endpoint_path,
                .refresh_endpoint_path = cfg.token.refresh_endpoint_path,
                .rotate_refresh_on_refresh = cfg.token.rotate_refresh_on_refresh,
                .rate_limit_ip_per_min = cfg.token.rate_limit_ip_per_min,
                .rate_limit_key_per_min = cfg.token.rate_limit_key_per_min,
                .ttl_seconds = cfg.jwt.ttl_seconds,
                .cache = &app.cache,
                .auth_code_enabled = cfg.token.auth_code_enabled,
                .auth_code_ttl_s = cfg.token.auth_code_ttl_s,
                .require_pkce = cfg.token.require_pkce,
                .allow_plain_pkce = cfg.token.allow_plain_pkce,
            });
        }
    }
    defer {
        if (token_endpoint_instance) |*te| te.deinit();
    }
    app.token_endpoint = if (token_endpoint_instance) |*te| te else null;

    var metrics_registry_inst: ?z_server_metrics.Registry = null;
    if (cfg.metrics.enabled) {
        metrics_registry_inst = z_server_metrics.Registry.init(z_server_metrics.getDefaultHttpMetrics());
        metrics_registry_inst.?.db = &z_server_db.metrics;
        metrics_registry_inst.?.cache = &z_server_cache.metrics;
        if (authenticator != null) metrics_registry_inst.?.auth = &z_server_auth.metrics;
        if (jwt_authenticator != null) metrics_registry_inst.?.jwt = &z_server_jwt.metrics;
        metrics_registry_inst.?.ratelimit = &@import("z_server_ratelimit").metrics;
        app.metrics_registry = &metrics_registry_inst.?;
        app.metrics_allowed_cidrs = cfg.metrics.allowed_cidrs;
    }

    var users_instance: ?z_server_users.Users = null;
    if (cfg.users.enabled) {
        const session_pepper_env = std.c.getenv("Z_SERVER_SESSION_PEPPER");
        if (session_pepper_env == null or std.mem.span(session_pepper_env.?).len == 0) {
            std.log.err("Z_SERVER_SESSION_PEPPER is required when users.enabled=true. Generate with: openssl rand -hex 32", .{});
            std.process.exit(1);
        }
        const session_pepper_str = std.mem.span(session_pepper_env.?);
        users_instance = try z_server_users.Users.init(allocator, g_io, &app.db, .{
            .session_pepper = session_pepper_str,
            .session_ttl_s = cfg.users.session_ttl_s,
            .require_verified_email = cfg.users.require_verified_email,
            .lockout_max_attempts = cfg.users.lockout_max_attempts,
            .lockout_base_seconds = cfg.users.lockout_base_seconds,
            .default_scopes = cfg.users.default_user_scopes,
            .max_concurrent_hashes = cfg.users.max_concurrent_hashes,
            .password_config = .{
                .memory_kib = cfg.users.password_memory_kib,
                .iterations = cfg.users.password_iterations,
                .parallelism = cfg.users.password_parallelism,
                .min_length = cfg.users.min_password_length,
                .max_length = cfg.users.max_password_length,
            },
        });
    }
    defer {
        if (users_instance) |*u| u.deinit();
    }
    app.users = if (users_instance) |*u| u else null;
    if (cfg.users.enabled) {
        const same_site: CookieSameSite = if (std.ascii.eqlIgnoreCase(cfg.users.cookie_same_site, "strict"))
            .strict
        else if (std.ascii.eqlIgnoreCase(cfg.users.cookie_same_site, "none"))
            .none
        else
            .lax;
        app.users_cookie = .{
            .cookie_enabled = cfg.users.cookie_enabled,
            .cookie_name = cfg.users.cookie_name,
            .cookie_path = cfg.users.cookie_path,
            .cookie_domain = cfg.users.cookie_domain,
            .cookie_secure = cfg.users.cookie_secure,
            .cookie_same_site = same_site,
            .csrf_enabled = cfg.users.csrf_enabled,
            .csrf_cookie_name = cfg.users.csrf_cookie_name,
            .csrf_header_name = cfg.users.csrf_header_name,
        };
        app.users_issue_jwt = cfg.users.issue_jwt_on_login;
    }

    var limiter_inst = z_server_ratelimit.Limiter.init(allocator, g_io, &app.cache);
    limiter_inst.trusted_proxies = cfg.auth.trusted_proxies;
    defer limiter_inst.deinit();
    app.limiter = &limiter_inst;

    var routes_buf: [48]z_server.ServerT(*App).Route = undefined;
    var routes_len: usize = 0;
    routes_buf[routes_len] = .{ .method = .GET, .path = "/", .handler = z_server_metrics.wrap("/", index) }; routes_len += 1;
    routes_buf[routes_len] = .{ .method = .GET, .path = "/health", .handler = z_server_metrics.wrap("/health", health) }; routes_len += 1;
    routes_buf[routes_len] = .{ .method = .GET, .path = "/internal/sync-check", .handler = z_server_metrics.wrap("/internal/sync-check", syncCheck) }; routes_len += 1;
    routes_buf[routes_len] = .{ .method = .GET, .path = "/items", .handler = z_server_metrics.wrap("/items", wrapAuth("items:read", items.list)) }; routes_len += 1;
    routes_buf[routes_len] = .{ .method = .GET, .path = "/items/:id", .handler = z_server_metrics.wrap("/items/:id", wrapAuth("items:read", items.getItem)) }; routes_len += 1;
    routes_buf[routes_len] = .{ .method = .POST, .path = "/items", .handler = z_server_metrics.wrap("/items", wrapAuth("items:write", items.create)) }; routes_len += 1;
    routes_buf[routes_len] = .{ .method = .PUT, .path = "/items/:id", .handler = z_server_metrics.wrap("/items/:id", wrapAuth("items:write", items.putItem)) }; routes_len += 1;
    routes_buf[routes_len] = .{ .method = .DELETE, .path = "/items/:id", .handler = z_server_metrics.wrap("/items/:id", wrapAuth("items:write", items.deleteItem)) }; routes_len += 1;
    if (cfg.token.enabled) {
        routes_buf[routes_len] = .{ .method = .POST, .path = cfg.token.endpoint_path, .handler = z_server_metrics.wrap("/auth/token", handleTokenEndpoint) }; routes_len += 1;
        routes_buf[routes_len] = .{ .method = .POST, .path = cfg.token.refresh_endpoint_path, .handler = z_server_metrics.wrap("/auth/refresh", handleRefreshEndpoint) }; routes_len += 1;
        if (cfg.token.auth_code_enabled) {
            const authz_path = if (cfg.token.authorize_endpoint_path.len > 0) cfg.token.authorize_endpoint_path else "/auth/authorize";
            routes_buf[routes_len] = .{ .method = .GET, .path = authz_path, .handler = z_server_metrics.wrap("/auth/authorize", z_server_ratelimit.wrap(.{ .capacity = 30, .window_seconds = 60, .by = .ip }, handleAuthorizeGet).*) }; routes_len += 1;
            routes_buf[routes_len] = .{ .method = .POST, .path = authz_path, .handler = z_server_metrics.wrap("/auth/authorize", z_server_ratelimit.wrap(.{ .capacity = 30, .window_seconds = 60, .by = .ip }, handleAuthorizePost).*) }; routes_len += 1;
        }
    }
    if (cfg.jwt.enabled and cfg.jwt.jwks_enabled) {
        routes_buf[routes_len] = .{ .method = .GET, .path = "/.well-known/jwks.json", .handler = z_server_metrics.wrap("/.well-known/jwks.json", handleJwks) }; routes_len += 1;
    }
    if (cfg.users.enabled) {
        routes_buf[routes_len] = .{ .method = .POST, .path = "/auth/register", .handler = z_server_metrics.wrap("/auth/register", z_server_ratelimit.wrap(.{ .capacity = 10, .window_seconds = 60, .by = .ip }, handleRegister).*) }; routes_len += 1;
        routes_buf[routes_len] = .{ .method = .POST, .path = "/auth/login", .handler = z_server_metrics.wrap("/auth/login", z_server_ratelimit.wrap(.{ .capacity = 15, .window_seconds = 60, .by = .ip }, handleLogin).*) }; routes_len += 1;
        routes_buf[routes_len] = .{ .method = .POST, .path = "/auth/logout", .handler = z_server_metrics.wrap("/auth/logout", handleLogout) }; routes_len += 1;
        routes_buf[routes_len] = .{ .method = .GET, .path = "/auth/whoami", .handler = z_server_metrics.wrap("/auth/whoami", handleWhoami) }; routes_len += 1;
        routes_buf[routes_len] = .{ .method = .GET, .path = "/auth/csrf", .handler = z_server_metrics.wrap("/auth/csrf", handleCsrf) }; routes_len += 1;
        routes_buf[routes_len] = .{ .method = .POST, .path = "/auth/session-token", .handler = z_server_metrics.wrap("/auth/session-token", handleSessionToJwt) }; routes_len += 1;
        routes_buf[routes_len] = .{ .method = .POST, .path = "/auth/verify-email", .handler = z_server_metrics.wrap("/auth/verify-email", z_server_ratelimit.wrap(.{ .capacity = 10, .window_seconds = 60, .by = .ip }, handleVerifyEmail).*) }; routes_len += 1;
        routes_buf[routes_len] = .{ .method = .POST, .path = "/auth/resend-verification", .handler = z_server_metrics.wrap("/auth/resend-verification", z_server_ratelimit.wrap(.{ .capacity = 5, .window_seconds = 60, .by = .ip }, handleResendVerification).*) }; routes_len += 1;
        routes_buf[routes_len] = .{ .method = .POST, .path = "/auth/password/forgot", .handler = z_server_metrics.wrap("/auth/password/forgot", z_server_ratelimit.wrap(.{ .capacity = 5, .window_seconds = 60, .by = .ip }, handlePasswordForgot).*) }; routes_len += 1;
        routes_buf[routes_len] = .{ .method = .POST, .path = "/auth/password/reset", .handler = z_server_metrics.wrap("/auth/password/reset", z_server_ratelimit.wrap(.{ .capacity = 10, .window_seconds = 60, .by = .ip }, handlePasswordReset).*) }; routes_len += 1;
        routes_buf[routes_len] = .{ .method = .POST, .path = "/auth/mfa/setup", .handler = z_server_metrics.wrap("/auth/mfa/setup", handleMfaSetup) }; routes_len += 1;
        routes_buf[routes_len] = .{ .method = .POST, .path = "/auth/mfa/confirm", .handler = z_server_metrics.wrap("/auth/mfa/confirm", handleMfaConfirm) }; routes_len += 1;
        routes_buf[routes_len] = .{ .method = .POST, .path = "/auth/mfa/verify", .handler = z_server_metrics.wrap("/auth/mfa/verify", z_server_ratelimit.wrap(.{ .capacity = 10, .window_seconds = 60, .by = .ip }, handleMfaVerify).*) }; routes_len += 1;
        routes_buf[routes_len] = .{ .method = .POST, .path = "/auth/mfa/disable", .handler = z_server_metrics.wrap("/auth/mfa/disable", handleMfaDisable) }; routes_len += 1;
        routes_buf[routes_len] = .{ .method = .POST, .path = "/auth/magic-link/request", .handler = z_server_metrics.wrap("/auth/magic-link/request", z_server_ratelimit.wrap(.{ .capacity = 5, .window_seconds = 60, .by = .ip }, handleMagicLinkRequest).*) }; routes_len += 1;
        routes_buf[routes_len] = .{ .method = .POST, .path = "/auth/magic-link/verify", .handler = z_server_metrics.wrap("/auth/magic-link/verify", z_server_ratelimit.wrap(.{ .capacity = 10, .window_seconds = 60, .by = .ip }, handleMagicLinkVerify).*) }; routes_len += 1;
        routes_buf[routes_len] = .{ .method = .POST, .path = "/auth/webauthn/register/options", .handler = z_server_metrics.wrap("/auth/webauthn/register/options", handleWebAuthnRegisterOptions) }; routes_len += 1;
        routes_buf[routes_len] = .{ .method = .POST, .path = "/auth/webauthn/register/verify", .handler = z_server_metrics.wrap("/auth/webauthn/register/verify", handleWebAuthnRegisterVerify) }; routes_len += 1;
        routes_buf[routes_len] = .{ .method = .POST, .path = "/auth/webauthn/login/options", .handler = z_server_metrics.wrap("/auth/webauthn/login/options", z_server_ratelimit.wrap(.{ .capacity = 20, .window_seconds = 60, .by = .ip }, handleWebAuthnLoginOptions).*) }; routes_len += 1;
        routes_buf[routes_len] = .{ .method = .POST, .path = "/auth/webauthn/login/verify", .handler = z_server_metrics.wrap("/auth/webauthn/login/verify", z_server_ratelimit.wrap(.{ .capacity = 15, .window_seconds = 60, .by = .ip }, handleWebAuthnLoginVerify).*) }; routes_len += 1;
    }
    if (cfg.metrics.enabled) {
        const m_path = if (cfg.metrics.path.len > 0) cfg.metrics.path else "/metrics";
        if (cfg.metrics.require_auth) {
            routes_buf[routes_len] = .{ .method = .GET, .path = m_path, .handler = z_server_metrics.wrap("/metrics", wrapAuth("metrics:read", handleMetricsEndpoint)) }; routes_len += 1;
        } else {
            routes_buf[routes_len] = .{ .method = .GET, .path = m_path, .handler = z_server_metrics.wrap("/metrics", handleMetricsEndpoint) }; routes_len += 1;
        }
    }

    var server = try z_server.ServerT(*App).initWithContext(allocator, g_io, .{
        .bind = cfg.server.bind,
        .workers = 1,
        .handler_threads = thread_pool_count,
        .max_body_size = cfg.server.max_body_size,
        .routes = routes_buf[0..routes_len],
    }, &app);
    defer server.deinit();

    var stdout_buffer: [1024]u8 = undefined;
    var stdout_file_writer: Io.File.Writer = .init(.stdout(), g_io, &stdout_buffer);
    const stdout = &stdout_file_writer.interface;
    try stdout.print("z-server {s}\n", .{version.version});
    try stdout.print("sqlite3 {s}\n", .{z_server_db.libversion()});
    try stdout.print("handler_threads {d}\n", .{thread_pool_count});
    try stdout.print("sqlite_pool {d}\n", .{sqlite_pool_count});
    try stdout.print("listening on {s}:{d}\n", .{ bind.host, bind.port });
    if (cfg.tls.enabled) {
        try stdout.print("tls listening on {s}\n", .{cfg.tls.bind});
    }
    if (cfg.auth.enabled) {
        try stdout.print("auth: api keys enabled\n", .{});
    }
    if (cfg.jwt.enabled) {
        try stdout.print("auth: jwt enabled (ttl={d}s)\n", .{cfg.jwt.ttl_seconds});
    }
    if (cfg.token.enabled) {
        try stdout.print("auth: token endpoint enabled ({s})\n", .{cfg.token.endpoint_path});
    }
    try stdout.flush();

    var tls_srv: ?*tls_server.TlsServer = null;
    if (cfg.tls.enabled) {
        tls_srv = tls_server.TlsServer.init(allocator, cfg.tls, bind.port) catch |err| {
            std.log.err("failed to initialize TLS server: {s}", .{@errorName(err)});
            std.process.exit(1);
        };
        tls_server_instance = tls_srv;
        tls_srv.?.start() catch |err| {
            std.log.err("failed to start TLS server: {s}", .{@errorName(err)});
            std.process.exit(1);
        };
    }
    defer {
        if (tls_srv) |ts| {
            tls_server_instance = null;
            ts.deinit();
        }
    }

    server_instance = &server;
    server.listen() catch |err| switch (err) {
        error.AddressInUse => {
            std.log.err("address {s}:{d} already in use", .{ bind.host, bind.port });
            std.process.exit(2);
        },
        else => return err,
    };
    app.db.deinit();
    app.cache.deinit();
}

fn shutdown(_: std.posix.SIG) callconv(.c) void {
    if (tls_server_instance) |ts| {
        tls_server_instance = null;
        ts.stop();
    }
    if (server_instance) |server| {
        server_instance = null;
        server.stop();
    }
}

pub fn handlerThreadCount(spec: ?[]const u8) u16 {
    if (parsePositiveU16(spec, "Z_SERVER_HANDLER_THREADS")) |n| return n;
    const nproc = std.Thread.getCpuCount() catch 2;
    const doubled = 2 * nproc;
    if (doubled < 4) return 4;
    if (doubled > 16) return 16;
    return @intCast(doubled);
}

pub fn sqlitePoolSize(spec: ?[]const u8, handler_threads: u16) u16 {
    if (parsePositiveU16(spec, "Z_SERVER_SQLITE_POOL")) |n| return n;
    return handler_threads;
}

fn parsePositiveU16(spec: ?[]const u8, name: []const u8) ?u16 {
    const value = spec orelse return null;
    const n = std.fmt.parseInt(u16, value, 10) catch {
        std.log.err("invalid {s} (want 1..65535)", .{name});
        std.process.exit(2);
    };
    if (n == 0) {
        std.log.err("invalid {s} (want >= 1)", .{name});
        std.process.exit(2);
    }
    return n;
}

pub fn index(_: *App, _: *httpz.Request, res: *httpz.Response) !void {
    try res.json(.{ .ok = true }, .{});
}

pub fn handleTokenEndpoint(app: *App, req: *httpz.Request, res: *httpz.Response) anyerror!void {
    if (app.token_endpoint) |te| {
        return te.handle(req, res);
    }
    res.status = 404;
}

pub fn handleRefreshEndpoint(app: *App, req: *httpz.Request, res: *httpz.Response) anyerror!void {
    if (app.token_endpoint) |te| {
        return te.handleRefresh(req, res);
    }
    res.status = 404;
}

pub fn handleAuthorizeGet(app: *App, req: *httpz.Request, res: *httpz.Response) anyerror!void {
    const te = app.token_endpoint orelse {
        res.status = 404;
        return;
    };
    if (!te.options.auth_code_enabled or app.users == null) {
        res.status = 404;
        return;
    }

    const params = try z_server_token.authorize.parseQueryParams(req);
    const val = try z_server_token.authorize.validateAuthorizeRequest(
        res.arena,
        te.jwt.pool,
        params,
        te.options.require_pkce,
        te.options.allow_plain_pkce,
    );

    const ok_req = switch (val) {
        .bad_client_or_redirect => |msg| {
            res.status = 400;
            try res.json(.{ .@"error" = "invalid_request", .error_description = msg }, .{});
            return;
        },
        .redirect_error => |re| {
            const loc = try z_server_token.authorize.buildRedirectLocation(res.arena, re.redirect_uri, "error", re.err_code, re.state);
            z_server_token.authorize.sendRedirect(res, loc);
            return;
        },
        .ok => |ok| ok,
    };

    const extracted = extractUserSession(app, req) orelse {
        return sendUnauthorized(res, "login_required");
    };
    const maybe_ctx = try app.users.?.validateSession(extracted.token);
    if (maybe_ctx == null) {
        return sendUnauthorized(res, "login_required");
    }
    var ctx = maybe_ctx.?;
    defer ctx.deinit(app.users.?.allocator);

    if (ok_req.client.is_trusted) {
        const code = try z_server_token.auth_code.issueCode(res.arena, app.io, te.jwt.pool, &te.jwt.primary_key, .{
            .client_id = ok_req.client.client_id,
            .user_id = ctx.user_id,
            .redirect_uri = ok_req.redirect_uri,
            .scope = ok_req.scope,
            .code_challenge = ok_req.code_challenge,
            .code_challenge_method = ok_req.code_challenge_method,
            .ttl_s = te.options.auth_code_ttl_s,
        });
        const loc = try z_server_token.authorize.buildRedirectLocation(res.arena, ok_req.redirect_uri, "code", code, ok_req.state);
        z_server_token.authorize.sendRedirect(res, loc);
        return;
    }

    var csrf_tok: ?[]const u8 = null;
    if (app.users_cookie.cookie_enabled and app.users_cookie.csrf_enabled) {
        const tok = try z_server_users.generateCsrfToken(res.arena, app.io, extracted.token, &app.users.?.session_pepper);
        try setCsrfCookie(app, res, tok, @intCast(app.users.?.session_ttl_s));
        csrf_tok = tok;
    }

    res.status = 200;
    res.content_type = .HTML;
    res.body = try z_server_token.authorize.renderConsentHtml(
        res.arena,
        ok_req.client.name,
        ok_req.client.client_id,
        ok_req.redirect_uri,
        ok_req.scope,
        ok_req.state,
        ok_req.code_challenge,
        ok_req.code_challenge_method,
        csrf_tok,
    );
}

pub fn handleAuthorizePost(app: *App, req: *httpz.Request, res: *httpz.Response) anyerror!void {
    const te = app.token_endpoint orelse {
        res.status = 404;
        return;
    };
    if (!te.options.auth_code_enabled or app.users == null) {
        res.status = 404;
        return;
    }

    const extracted = extractUserSession(app, req) orelse {
        return sendUnauthorized(res, "unauthorized");
    };
    const maybe_ctx = try app.users.?.validateSession(extracted.token);
    if (maybe_ctx == null) {
        return sendUnauthorized(res, "unauthorized");
    }
    var ctx = maybe_ctx.?;
    defer ctx.deinit(app.users.?.allocator);

    if (extracted.source == .cookie and app.users_cookie.csrf_enabled) {
        if (!verifyRequestCsrf(app, req, extracted.token)) {
            return sendCsrfForbidden(res);
        }
    }

    const params = try z_server_token.authorize.parseBodyParams(res.arena, req);
    const val = try z_server_token.authorize.validateAuthorizeRequest(
        res.arena,
        te.jwt.pool,
        params,
        te.options.require_pkce,
        te.options.allow_plain_pkce,
    );

    const ok_req = switch (val) {
        .bad_client_or_redirect => |msg| {
            res.status = 400;
            try res.json(.{ .@"error" = "invalid_request", .error_description = msg }, .{});
            return;
        },
        .redirect_error => |re| {
            const loc = try z_server_token.authorize.buildRedirectLocation(res.arena, re.redirect_uri, "error", re.err_code, re.state);
            z_server_token.authorize.sendRedirect(res, loc);
            return;
        },
        .ok => |ok| ok,
    };

    if (params.decision) |d| {
        if (std.mem.eql(u8, d, "deny")) {
            const loc = try z_server_token.authorize.buildRedirectLocation(res.arena, ok_req.redirect_uri, "error", "access_denied", ok_req.state);
            z_server_token.authorize.sendRedirect(res, loc);
            return;
        }
    }

    const code = try z_server_token.auth_code.issueCode(res.arena, app.io, te.jwt.pool, &te.jwt.primary_key, .{
        .client_id = ok_req.client.client_id,
        .user_id = ctx.user_id,
        .redirect_uri = ok_req.redirect_uri,
        .scope = ok_req.scope,
        .code_challenge = ok_req.code_challenge,
        .code_challenge_method = ok_req.code_challenge_method,
        .ttl_s = te.options.auth_code_ttl_s,
    });
    const loc = try z_server_token.authorize.buildRedirectLocation(res.arena, ok_req.redirect_uri, "code", code, ok_req.state);
    z_server_token.authorize.sendRedirect(res, loc);
}

pub fn handleRegister(app: *App, req: *httpz.Request, res: *httpz.Response) anyerror!void {
    if (app.users == null) {
        res.status = 404;
        return;
    }
    const body = req.body() orelse {
        res.status = 400;
        try res.json(.{ .@"error" = "missing_body" }, .{});
        return;
    };
    const RegisterReq = struct {
        email: ?[]const u8 = null,
        password: ?[]const u8 = null,
    };
    const parsed = std.json.parseFromSlice(RegisterReq, req.arena, body, .{ .ignore_unknown_fields = true }) catch {
        res.status = 400;
        try res.json(.{ .@"error" = "invalid_json" }, .{});
        return;
    };
    defer parsed.deinit();

    const email = parsed.value.email orelse {
        res.status = 400;
        try res.json(.{ .@"error" = "missing_email" }, .{});
        return;
    };
    const password = parsed.value.password orelse {
        res.status = 400;
        try res.json(.{ .@"error" = "missing_password" }, .{});
        return;
    };

    var user = app.users.?.register(email, password) catch |err| switch (err) {
        error.InvalidEmail => {
            res.status = 400;
            try res.json(.{ .@"error" = "invalid_email" }, .{});
            return;
        },
        error.InvalidPassword => {
            res.status = 400;
            try res.json(.{ .@"error" = "invalid_password" }, .{});
            return;
        },
        error.EmailAlreadyRegistered => {
            res.status = 409;
            try res.json(.{ .@"error" = "email_already_registered" }, .{});
            return;
        },
        error.ServerBusy => {
            res.status = 503;
            res.header("Retry-After", "1");
            try res.json(.{ .@"error" = "server_busy" }, .{});
            return;
        },
        else => return err,
    };
    defer user.deinit(app.users.?.allocator);

    res.status = 201;
    try res.json(.{
        .user_id = user.id,
        .email = user.email,
    }, .{});
}

pub fn handleLogin(app: *App, req: *httpz.Request, res: *httpz.Response) anyerror!void {
    if (app.users == null) {
        res.status = 404;
        return;
    }
    const body = req.body() orelse {
        res.status = 400;
        try res.json(.{ .@"error" = "invalid_json" }, .{});
        return;
    };
    const LoginReq = struct {
        email: ?[]const u8 = null,
        password: ?[]const u8 = null,
    };
    const parsed = std.json.parseFromSlice(LoginReq, req.arena, body, .{ .ignore_unknown_fields = true }) catch {
        res.status = 400;
        try res.json(.{ .@"error" = "invalid_json" }, .{});
        return;
    };
    defer parsed.deinit();

    const email = parsed.value.email orelse {
        res.status = 400;
        try res.json(.{ .@"error" = "missing_email" }, .{});
        return;
    };
    const password = parsed.value.password orelse {
        res.status = 400;
        try res.json(.{ .@"error" = "missing_password" }, .{});
        return;
    };

    const client_ip = z_server_metrics.extractClientIp(req, res.arena);
    const user_agent = req.header("user-agent");

    var session = app.users.?.login(email, password, client_ip, user_agent) catch |err| switch (err) {
        error.AccountDisabled => {
            res.status = 401;
            try res.json(.{ .@"error" = "account_disabled" }, .{});
            return;
        },
        error.AccountLocked => {
            res.status = 429;
            res.header("Retry-After", "60");
            try res.json(.{ .@"error" = "account_locked" }, .{});
            return;
        },
        error.EmailNotVerified => {
            res.status = 403;
            try res.json(.{ .@"error" = "email_not_verified" }, .{});
            return;
        },
        error.InvalidCredentials => {
            res.status = 401;
            try res.json(.{ .@"error" = "invalid_credentials" }, .{});
            return;
        },
        error.ServerBusy => {
            res.status = 503;
            res.header("Retry-After", "1");
            try res.json(.{ .@"error" = "server_busy" }, .{});
            return;
        },
        else => return err,
    };
    defer session.deinit(app.users.?.allocator);

    // If MFA (TOTP) is enabled for this user, revoke the temporary session and return mfa_required
    if (try z_server_users.totp.isMfaEnabled(&app.db, session.user_id)) {
        app.users.?.logout(session.session_id) catch {};
        const mfa_tok = try z_server_users.totp.createMfaChallenge(
            res.arena,
            app.io,
            &app.db,
            &app.users.?.session_pepper,
            session.user_id,
            z_server_users.impl.getUnixTimestamp(),
        );
        res.status = 200;
        try res.json(.{ .mfa_required = true, .mfa_token = mfa_tok }, .{});
        return;
    }

    try emitSessionResponse(app, res, &session);
}

fn emitSessionResponse(app: *App, res: *httpz.Response, session: *const z_server_users.Session) !void {
    var csrf_token: ?[]const u8 = null;
    if (app.users_cookie.cookie_enabled) {
        try setSessionCookie(app, res, session.session_id, @intCast(app.users.?.session_ttl_s));
        if (app.users_cookie.csrf_enabled) {
            const tok = try z_server_users.generateCsrfToken(res.arena, app.io, session.session_id, &app.users.?.session_pepper);
            try setCsrfCookie(app, res, tok, @intCast(app.users.?.session_ttl_s));
            csrf_token = tok;
        }
    }

    var access_token: ?[]const u8 = null;
    var refresh_token: ?[]const u8 = null;
    if (app.users_issue_jwt) {
        if (app.jwt_auth) |jwt_ptr| {
            const sub = try std.fmt.allocPrint(res.arena, "user:{d}", .{session.user_id});
            access_token = try jwt_ptr.issue(res.arena, sub, session.scopes, jwt_ptr.options.ttl_seconds);
            const rt = try z_server_jwt.createRefreshToken(res.arena, app.io, jwt_ptr.pool, &jwt_ptr.primary_key, sub, session.scopes);
            refresh_token = try res.arena.dupe(u8, rt.plaintext());
        }
    }

    res.status = 200;
    try res.json(.{
        .session_id = session.session_id,
        .user_id = session.user_id,
        .expires_at = session.expires_at,
        .csrf_token = csrf_token,
        .access_token = access_token,
        .refresh_token = refresh_token,
    }, .{});
}

pub fn handleJwks(app: *App, _: *httpz.Request, res: *httpz.Response) anyerror!void {
    const jwt_ptr = app.jwt_auth orelse {
        res.status = 404;
        return;
    };
    res.status = 200;
    res.header("Cache-Control", "public, max-age=300");
    res.content_type = .JSON;
    res.body = try jwt_ptr.jwksJson(res.arena);
}

pub fn handleSessionToJwt(app: *App, req: *httpz.Request, res: *httpz.Response) anyerror!void {
    const users_ptr = app.users orelse {
        res.status = 404;
        return;
    };
    const jwt_ptr = app.jwt_auth orelse {
        res.status = 404;
        return;
    };
    const extracted = extractUserSession(app, req) orelse return sendUnauthorized(res, "unauthorized");
    if (extracted.source == .cookie and app.users_cookie.csrf_enabled) {
        if (!verifyRequestCsrf(app, req, extracted.token)) return sendCsrfForbidden(res);
    }
    var ctx = (try users_ptr.validateSession(extracted.token)) orelse return sendUnauthorized(res, "unauthorized");
    defer ctx.deinit(users_ptr.allocator);

    const sub = try std.fmt.allocPrint(res.arena, "user:{d}", .{ctx.user_id});
    const access_token = try jwt_ptr.issue(res.arena, sub, ctx.scopes, jwt_ptr.options.ttl_seconds);
    const rt = try z_server_jwt.createRefreshToken(res.arena, app.io, jwt_ptr.pool, &jwt_ptr.primary_key, sub, ctx.scopes);

    res.status = 200;
    res.header("Cache-Control", "no-store");
    try res.json(.{
        .access_token = access_token,
        .token_type = "Bearer",
        .expires_in = jwt_ptr.options.ttl_seconds,
        .refresh_token = try res.arena.dupe(u8, rt.plaintext()),
        .scope = ctx.scopes,
    }, .{});
}

pub fn handleVerifyEmail(app: *App, req: *httpz.Request, res: *httpz.Response) anyerror!void {
    const users_ptr = app.users orelse {
        res.status = 404;
        return;
    };
    const Body = struct { token: ?[]const u8 = null };
    const body = req.body() orelse return res.json(.{ .@"error" = "missing_body" }, .{});
    const parsed = std.json.parseFromSlice(Body, res.arena, body, .{ .ignore_unknown_fields = true }) catch {
        res.status = 400;
        return res.json(.{ .@"error" = "invalid_json" }, .{});
    };
    const tok = parsed.value.token orelse {
        res.status = 400;
        return res.json(.{ .@"error" = "missing_token" }, .{});
    };
    users_ptr.verifyEmailToken(tok) catch {
        res.status = 400;
        return res.json(.{ .@"error" = "invalid_token" }, .{});
    };
    res.status = 200;
    try res.json(.{ .verified = true }, .{});
}

pub fn handleResendVerification(app: *App, req: *httpz.Request, res: *httpz.Response) anyerror!void {
    const users_ptr = app.users orelse {
        res.status = 404;
        return;
    };
    const Body = struct { email: ?[]const u8 = null };
    const body = req.body() orelse {
        res.status = 400;
        return res.json(.{ .@"error" = "missing_body" }, .{});
    };
    const parsed = std.json.parseFromSlice(Body, res.arena, body, .{ .ignore_unknown_fields = true }) catch {
        res.status = 400;
        return res.json(.{ .@"error" = "invalid_json" }, .{});
    };
    const email = parsed.value.email orelse {
        res.status = 400;
        return res.json(.{ .@"error" = "missing_email" }, .{});
    };
    if (try users_ptr.requestAccountToken(email, "verify_email", 86400)) |tok| {
        users_ptr.allocator.free(tok);
    }
    res.status = 200;
    try res.json(.{ .ok = true }, .{});
}

pub fn handlePasswordForgot(app: *App, req: *httpz.Request, res: *httpz.Response) anyerror!void {
    const users_ptr = app.users orelse {
        res.status = 404;
        return;
    };
    const Body = struct { email: ?[]const u8 = null };
    const body = req.body() orelse {
        res.status = 400;
        return res.json(.{ .@"error" = "missing_body" }, .{});
    };
    const parsed = std.json.parseFromSlice(Body, res.arena, body, .{ .ignore_unknown_fields = true }) catch {
        res.status = 400;
        return res.json(.{ .@"error" = "invalid_json" }, .{});
    };
    const email = parsed.value.email orelse {
        res.status = 400;
        return res.json(.{ .@"error" = "missing_email" }, .{});
    };
    if (try users_ptr.requestAccountToken(email, "reset_password", 900)) |tok| {
        users_ptr.allocator.free(tok);
    }
    res.status = 200;
    try res.json(.{ .ok = true }, .{});
}

pub fn handlePasswordReset(app: *App, req: *httpz.Request, res: *httpz.Response) anyerror!void {
    const users_ptr = app.users orelse {
        res.status = 404;
        return;
    };
    const Body = struct { token: ?[]const u8 = null, new_password: ?[]const u8 = null };
    const body = req.body() orelse {
        res.status = 400;
        return res.json(.{ .@"error" = "missing_body" }, .{});
    };
    const parsed = std.json.parseFromSlice(Body, res.arena, body, .{ .ignore_unknown_fields = true }) catch {
        res.status = 400;
        return res.json(.{ .@"error" = "invalid_json" }, .{});
    };
    const tok = parsed.value.token orelse {
        res.status = 400;
        return res.json(.{ .@"error" = "missing_token" }, .{});
    };
    const npw = parsed.value.new_password orelse {
        res.status = 400;
        return res.json(.{ .@"error" = "missing_password" }, .{});
    };
    users_ptr.resetPasswordWithToken(tok, npw) catch |err| switch (err) {
        error.InvalidPassword => {
            res.status = 400;
            return res.json(.{ .@"error" = "invalid_password" }, .{});
        },
        error.InvalidAccountToken => {
            res.status = 400;
            return res.json(.{ .@"error" = "invalid_token" }, .{});
        },
        error.ServerBusy => {
            res.status = 503;
            res.header("Retry-After", "1");
            return res.json(.{ .@"error" = "server_busy" }, .{});
        },
        else => return err,
    };
    res.status = 200;
    try res.json(.{ .reset = true }, .{});
}

pub fn handleMfaSetup(app: *App, req: *httpz.Request, res: *httpz.Response) anyerror!void {
    const users_ptr = app.users orelse {
        res.status = 404;
        return;
    };
    const extracted = extractUserSession(app, req) orelse return sendUnauthorized(res, "unauthorized");
    if (extracted.source == .cookie and app.users_cookie.csrf_enabled) {
        if (!verifyRequestCsrf(app, req, extracted.token)) return sendCsrfForbidden(res);
    }
    var ctx = (try users_ptr.validateSession(extracted.token)) orelse return sendUnauthorized(res, "unauthorized");
    defer ctx.deinit(users_ptr.allocator);

    var setup = try z_server_users.totp.setupTotp(res.arena, app.io, &app.db, &users_ptr.session_pepper, ctx.user_id, ctx.email, app.mfa_issuer);
    defer setup.deinit(res.arena);

    res.status = 200;
    try res.json(.{
        .secret = setup.secret_b32,
        .otpauth_uri = setup.otpauth_uri,
        .recovery_codes = setup.recovery_codes,
    }, .{});
}

pub fn handleMfaConfirm(app: *App, req: *httpz.Request, res: *httpz.Response) anyerror!void {
    const users_ptr = app.users orelse {
        res.status = 404;
        return;
    };
    const extracted = extractUserSession(app, req) orelse return sendUnauthorized(res, "unauthorized");
    if (extracted.source == .cookie and app.users_cookie.csrf_enabled) {
        if (!verifyRequestCsrf(app, req, extracted.token)) return sendCsrfForbidden(res);
    }
    var ctx = (try users_ptr.validateSession(extracted.token)) orelse return sendUnauthorized(res, "unauthorized");
    defer ctx.deinit(users_ptr.allocator);

    const Body = struct { code: ?[]const u8 = null };
    const parsed = std.json.parseFromSlice(Body, res.arena, req.body() orelse "", .{ .ignore_unknown_fields = true }) catch {
        res.status = 400;
        return res.json(.{ .@"error" = "invalid_json" }, .{});
    };
    const code = parsed.value.code orelse {
        res.status = 400;
        return res.json(.{ .@"error" = "missing_code" }, .{});
    };

    const ok = try z_server_users.totp.confirmAndEnableTotp(res.arena, &app.db, ctx.user_id, code, z_server_users.impl.getUnixTimestamp());
    if (!ok) {
        res.status = 400;
        return res.json(.{ .@"error" = "invalid_code" }, .{});
    }
    res.status = 200;
    try res.json(.{ .mfa_enabled = true }, .{});
}

pub fn handleMfaVerify(app: *App, req: *httpz.Request, res: *httpz.Response) anyerror!void {
    const users_ptr = app.users orelse {
        res.status = 404;
        return;
    };
    const Body = struct { mfa_token: ?[]const u8 = null, code: ?[]const u8 = null };
    const parsed = std.json.parseFromSlice(Body, res.arena, req.body() orelse "", .{ .ignore_unknown_fields = true }) catch {
        res.status = 400;
        return res.json(.{ .@"error" = "invalid_json" }, .{});
    };
    const mfa_tok = parsed.value.mfa_token orelse {
        res.status = 400;
        return res.json(.{ .@"error" = "missing_mfa_token" }, .{});
    };
    const code = parsed.value.code orelse {
        res.status = 400;
        return res.json(.{ .@"error" = "missing_code" }, .{});
    };

    const uid = (try z_server_users.totp.verifyMfaChallenge(
        res.arena,
        &app.db,
        &users_ptr.session_pepper,
        mfa_tok,
        code,
        z_server_users.impl.getUnixTimestamp(),
    )) orelse {
        res.status = 401;
        return res.json(.{ .@"error" = "invalid_mfa_code" }, .{});
    };

    var sess = try users_ptr.createSessionForUser(uid, users_ptr.default_scopes, z_server_metrics.extractClientIp(req, res.arena), req.header("user-agent"));
    defer sess.deinit(users_ptr.allocator);
    try emitSessionResponse(app, res, &sess);
}

pub fn handleMfaDisable(app: *App, req: *httpz.Request, res: *httpz.Response) anyerror!void {
    const users_ptr = app.users orelse {
        res.status = 404;
        return;
    };
    const extracted = extractUserSession(app, req) orelse return sendUnauthorized(res, "unauthorized");
    if (extracted.source == .cookie and app.users_cookie.csrf_enabled) {
        if (!verifyRequestCsrf(app, req, extracted.token)) return sendCsrfForbidden(res);
    }
    var ctx = (try users_ptr.validateSession(extracted.token)) orelse return sendUnauthorized(res, "unauthorized");
    defer ctx.deinit(users_ptr.allocator);

    try z_server_users.totp.disableMfa(&app.db, ctx.user_id);
    res.status = 200;
    try res.json(.{ .mfa_enabled = false }, .{});
}

pub fn handleMagicLinkRequest(app: *App, req: *httpz.Request, res: *httpz.Response) anyerror!void {
    const users_ptr = app.users orelse {
        res.status = 404;
        return;
    };
    const Body = struct { email: ?[]const u8 = null };
    const parsed = std.json.parseFromSlice(Body, res.arena, req.body() orelse "", .{ .ignore_unknown_fields = true }) catch {
        res.status = 400;
        return res.json(.{ .@"error" = "invalid_json" }, .{});
    };
    const email = parsed.value.email orelse {
        res.status = 400;
        return res.json(.{ .@"error" = "missing_email" }, .{});
    };
    if (try users_ptr.findByEmail(email)) |u_const| {
        var u = u_const;
        defer u.deinit(users_ptr.allocator);
        if (!u.disabled) {
            const tok = try z_server_users.magic_link.issueMagicToken(
                users_ptr.allocator,
                app.io,
                &app.db,
                &users_ptr.session_pepper,
                u.id,
                600,
                z_server_users.impl.getUnixTimestamp(),
            );
            users_ptr.allocator.free(tok);
        }
    }
    res.status = 200;
    try res.json(.{ .sent = true }, .{});
}

pub fn handleMagicLinkVerify(app: *App, req: *httpz.Request, res: *httpz.Response) anyerror!void {
    const users_ptr = app.users orelse {
        res.status = 404;
        return;
    };
    const Body = struct { token: ?[]const u8 = null };
    const parsed = std.json.parseFromSlice(Body, res.arena, req.body() orelse "", .{ .ignore_unknown_fields = true }) catch {
        res.status = 400;
        return res.json(.{ .@"error" = "invalid_json" }, .{});
    };
    const tok = parsed.value.token orelse {
        res.status = 400;
        return res.json(.{ .@"error" = "missing_token" }, .{});
    };
    const mu = (try z_server_users.magic_link.consumeMagicToken(
        res.arena,
        &app.db,
        &users_ptr.session_pepper,
        tok,
        z_server_users.impl.getUnixTimestamp(),
    )) orelse {
        res.status = 401;
        return res.json(.{ .@"error" = "invalid_token" }, .{});
    };
    var sess = try users_ptr.createSessionForUser(mu.user_id, mu.scopes, z_server_metrics.extractClientIp(req, res.arena), req.header("user-agent"));
    defer sess.deinit(users_ptr.allocator);
    try emitSessionResponse(app, res, &sess);
}

pub fn handleWebAuthnRegisterOptions(app: *App, req: *httpz.Request, res: *httpz.Response) anyerror!void {
    const users_ptr = app.users orelse {
        res.status = 404;
        return;
    };
    const extracted = extractUserSession(app, req) orelse return sendUnauthorized(res, "unauthorized");
    if (extracted.source == .cookie and app.users_cookie.csrf_enabled) {
        if (!verifyRequestCsrf(app, req, extracted.token)) return sendCsrfForbidden(res);
    }
    var ctx = (try users_ptr.validateSession(extracted.token)) orelse return sendUnauthorized(res, "unauthorized");
    defer ctx.deinit(users_ptr.allocator);

    const challenge = try z_server_users.webauthn.createChallenge(
        res.arena,
        app.io,
        &app.db,
        &users_ptr.session_pepper,
        ctx.user_id,
        "register",
        z_server_users.impl.getUnixTimestamp(),
    );
    res.status = 200;
    try res.json(.{ .challenge = challenge, .rp_id = app.webauthn_rp_id }, .{});
}

pub fn handleWebAuthnRegisterVerify(app: *App, req: *httpz.Request, res: *httpz.Response) anyerror!void {
    const users_ptr = app.users orelse {
        res.status = 404;
        return;
    };
    const extracted = extractUserSession(app, req) orelse return sendUnauthorized(res, "unauthorized");
    if (extracted.source == .cookie and app.users_cookie.csrf_enabled) {
        if (!verifyRequestCsrf(app, req, extracted.token)) return sendCsrfForbidden(res);
    }
    var ctx = (try users_ptr.validateSession(extracted.token)) orelse return sendUnauthorized(res, "unauthorized");
    defer ctx.deinit(users_ptr.allocator);

    const Body = struct {
        challenge: ?[]const u8 = null,
        credential_id: ?[]const u8 = null,
        client_data_b64: ?[]const u8 = null,
        auth_data_b64: ?[]const u8 = null,
        cose_key_b64: ?[]const u8 = null,
    };
    const parsed = std.json.parseFromSlice(Body, res.arena, req.body() orelse "", .{ .ignore_unknown_fields = true }) catch {
        res.status = 400;
        return res.json(.{ .@"error" = "invalid_json" }, .{});
    };
    const ch = parsed.value.challenge orelse return res.json(.{ .@"error" = "missing_challenge" }, .{});
    const cid = parsed.value.credential_id orelse return res.json(.{ .@"error" = "missing_credential_id" }, .{});
    const cd_b64 = parsed.value.client_data_b64 orelse return res.json(.{ .@"error" = "missing_client_data" }, .{});
    const ad_b64 = parsed.value.auth_data_b64 orelse return res.json(.{ .@"error" = "missing_auth_data" }, .{});
    const ck_b64 = parsed.value.cose_key_b64 orelse return res.json(.{ .@"error" = "missing_cose_key" }, .{});

    const consumed = (try z_server_users.webauthn.consumeChallenge(&app.db, &users_ptr.session_pepper, ch, "register", z_server_users.impl.getUnixTimestamp())) orelse {
        res.status = 400;
        return res.json(.{ .@"error" = "invalid_challenge" }, .{});
    };
    if (consumed.user_id == null or consumed.user_id.? != ctx.user_id) {
        res.status = 400;
        return res.json(.{ .@"error" = "invalid_challenge" }, .{});
    }

    _ = z_server_users.webauthn.verifyClientData(res.arena, cd_b64, "webauthn.create", ch, app.webauthn_origin) catch {
        res.status = 400;
        return res.json(.{ .@"error" = "invalid_client_data" }, .{});
    };

    const dec = std.base64.url_safe_no_pad.Decoder;
    const ad_len = dec.calcSizeForSlice(ad_b64) catch {
        res.status = 400;
        return res.json(.{ .@"error" = "invalid_auth_data" }, .{});
    };
    const ad = try res.arena.alloc(u8, ad_len);
    dec.decode(ad, ad_b64) catch {
        res.status = 400;
        return res.json(.{ .@"error" = "invalid_auth_data" }, .{});
    };
    const sign_count = z_server_users.webauthn.verifyRpIdHashAndFlags(ad, app.webauthn_rp_id, false) catch {
        res.status = 400;
        return res.json(.{ .@"error" = "invalid_auth_data" }, .{});
    };

    const ck_len = dec.calcSizeForSlice(ck_b64) catch {
        res.status = 400;
        return res.json(.{ .@"error" = "invalid_cose_key" }, .{});
    };
    const ck = try res.arena.alloc(u8, ck_len);
    dec.decode(ck, ck_b64) catch {
        res.status = 400;
        return res.json(.{ .@"error" = "invalid_cose_key" }, .{});
    };
    const cose = z_server_users.webauthn.parseCoseKey(ck) catch {
        res.status = 400;
        return res.json(.{ .@"error" = "unsupported_cose_key" }, .{});
    };

    try z_server_users.webauthn.registerCredential(&app.db, ctx.user_id, cid, cose, sign_count, res.arena);
    res.status = 201;
    try res.json(.{ .registered = true }, .{});
}

pub fn handleWebAuthnLoginOptions(app: *App, _: *httpz.Request, res: *httpz.Response) anyerror!void {
    const users_ptr = app.users orelse {
        res.status = 404;
        return;
    };
    const challenge = try z_server_users.webauthn.createChallenge(
        res.arena,
        app.io,
        &app.db,
        &users_ptr.session_pepper,
        null,
        "login",
        z_server_users.impl.getUnixTimestamp(),
    );
    res.status = 200;
    try res.json(.{ .challenge = challenge, .rp_id = app.webauthn_rp_id }, .{});
}

pub fn handleWebAuthnLoginVerify(app: *App, req: *httpz.Request, res: *httpz.Response) anyerror!void {
    const users_ptr = app.users orelse {
        res.status = 404;
        return;
    };
    const Body = struct {
        challenge: ?[]const u8 = null,
        credential_id: ?[]const u8 = null,
        client_data_b64: ?[]const u8 = null,
        auth_data_b64: ?[]const u8 = null,
        signature_b64: ?[]const u8 = null,
    };
    const parsed = std.json.parseFromSlice(Body, res.arena, req.body() orelse "", .{ .ignore_unknown_fields = true }) catch {
        res.status = 400;
        return res.json(.{ .@"error" = "invalid_json" }, .{});
    };
    const ch = parsed.value.challenge orelse return res.json(.{ .@"error" = "missing_challenge" }, .{});
    const cid = parsed.value.credential_id orelse return res.json(.{ .@"error" = "missing_credential_id" }, .{});
    const cd_b64 = parsed.value.client_data_b64 orelse return res.json(.{ .@"error" = "missing_client_data" }, .{});
    const ad_b64 = parsed.value.auth_data_b64 orelse return res.json(.{ .@"error" = "missing_auth_data" }, .{});
    const sig_b64 = parsed.value.signature_b64 orelse return res.json(.{ .@"error" = "missing_signature" }, .{});

    _ = (try z_server_users.webauthn.consumeChallenge(&app.db, &users_ptr.session_pepper, ch, "login", z_server_users.impl.getUnixTimestamp())) orelse {
        res.status = 401;
        return res.json(.{ .@"error" = "invalid_challenge" }, .{});
    };

    const cd_json = z_server_users.webauthn.verifyClientData(res.arena, cd_b64, "webauthn.get", ch, app.webauthn_origin) catch {
        res.status = 401;
        return res.json(.{ .@"error" = "invalid_client_data" }, .{});
    };

    const dec = std.base64.url_safe_no_pad.Decoder;
    const ad_len = dec.calcSizeForSlice(ad_b64) catch return res.json(.{ .@"error" = "invalid_auth_data" }, .{});
    const ad = try res.arena.alloc(u8, ad_len);
    dec.decode(ad, ad_b64) catch return res.json(.{ .@"error" = "invalid_auth_data" }, .{});
    const new_sc = z_server_users.webauthn.verifyRpIdHashAndFlags(ad, app.webauthn_rp_id, false) catch {
        res.status = 401;
        return res.json(.{ .@"error" = "invalid_auth_data" }, .{});
    };

    const sig_len = dec.calcSizeForSlice(sig_b64) catch return res.json(.{ .@"error" = "invalid_signature" }, .{});
    const sig = try res.arena.alloc(u8, sig_len);
    dec.decode(sig, sig_b64) catch return res.json(.{ .@"error" = "invalid_signature" }, .{});

    const verified = (try z_server_users.webauthn.verifyAssertion(res.arena, &app.db, cid, ad, cd_json, sig, new_sc)) orelse {
        res.status = 401;
        return res.json(.{ .@"error" = "invalid_assertion" }, .{});
    };
    var sess = try users_ptr.createSessionForUser(verified.user_id, verified.scopes, z_server_metrics.extractClientIp(req, res.arena), req.header("user-agent"));
    defer sess.deinit(users_ptr.allocator);
    try emitSessionResponse(app, res, &sess);
}

pub fn handleLogout(app: *App, req: *httpz.Request, res: *httpz.Response) anyerror!void {
    if (app.users == null) {
        res.status = 404;
        return;
    }
    const extracted = extractUserSession(app, req) orelse {
        res.status = 401;
        res.header("WWW-Authenticate", "Bearer realm=\"z-server\", error=\"invalid_token\"");
        try res.json(.{ .@"error" = "missing_token" }, .{});
        return;
    };

    if (extracted.source == .cookie and app.users_cookie.csrf_enabled) {
        if (!verifyRequestCsrf(app, req, extracted.token)) {
            return sendCsrfForbidden(res);
        }
    }

    app.users.?.logout(extracted.token) catch |err| switch (err) {
        error.InvalidSession => {
            res.status = 401;
            res.header("WWW-Authenticate", "Bearer realm=\"z-server\", error=\"invalid_token\"");
            try res.json(.{ .@"error" = "invalid_session" }, .{});
            return;
        },
        else => return err,
    };

    if (app.users_cookie.cookie_enabled) {
        try setSessionCookie(app, res, "", 0);
        if (app.users_cookie.csrf_enabled) {
            try setCsrfCookie(app, res, "", 0);
        }
    }

    res.status = 200;
    try res.json(.{ .revoked = true }, .{});
}

pub fn handleWhoami(app: *App, req: *httpz.Request, res: *httpz.Response) anyerror!void {
    if (app.users == null) {
        res.status = 404;
        return;
    }
    const extracted = extractUserSession(app, req) orelse {
        res.status = 401;
        res.header("WWW-Authenticate", "Bearer realm=\"z-server\", error=\"invalid_token\"");
        try res.json(.{ .@"error" = "unauthorized" }, .{});
        return;
    };

    const maybe_ctx = app.users.?.validateSession(extracted.token) catch |err| return err;
    if (maybe_ctx) |session_ctx| {
        var ctx = session_ctx;
        defer ctx.deinit(app.users.?.allocator);
        res.status = 200;
        try res.json(.{
            .user_id = ctx.user_id,
            .email = ctx.email,
            .created_at = ctx.created_at,
        }, .{});
    } else {
        res.status = 401;
        res.header("WWW-Authenticate", "Bearer realm=\"z-server\", error=\"invalid_token\"");
        try res.json(.{ .@"error" = "unauthorized" }, .{});
    }
}

pub fn handleCsrf(app: *App, req: *httpz.Request, res: *httpz.Response) anyerror!void {
    if (app.users == null) {
        res.status = 404;
        return;
    }
    const extracted = extractUserSession(app, req) orelse {
        return sendUnauthorized(res, "unauthorized");
    };
    const maybe_ctx = try app.users.?.validateSession(extracted.token);
    if (maybe_ctx) |session_ctx| {
        var ctx = session_ctx;
        defer ctx.deinit(app.users.?.allocator);
        const tok = try z_server_users.generateCsrfToken(res.arena, app.io, extracted.token, &app.users.?.session_pepper);
        if (app.users_cookie.cookie_enabled and app.users_cookie.csrf_enabled) {
            try setCsrfCookie(app, res, tok, @intCast(app.users.?.session_ttl_s));
        }
        res.status = 200;
        try res.json(.{ .csrf_token = tok }, .{});
    } else {
        return sendUnauthorized(res, "unauthorized");
    }
}

pub fn handleMetricsEndpoint(app: *App, req: *httpz.Request, res: *httpz.Response) anyerror!void {
    if (app.metrics_allowed_cidrs.len > 0) {
        const client_ip = z_server_metrics.extractClientIp(req, res.arena);
        if (!z_server_metrics.isIpAllowed(client_ip, app.metrics_allowed_cidrs)) {
            res.status = 403;
            try res.json(.{ .@"error" = "forbidden" }, .{});
            return;
        }
    }

    if (app.metrics_registry) |reg| {
        try z_server_metrics.handleMetrics(reg, req, res);
    } else {
        try z_server_metrics.handleMetrics(z_server_metrics.getDefaultRegistry(), req, res);
    }
}

pub fn health(app: *App, _: *httpz.Request, res: *httpz.Response) !void {
    const db_ok = checkDb(app);
    const cache_ok = checkCache(app);
    if (!db_ok or !cache_ok) res.status = 503;
    const io_bytes = procstat.ioBytes();
    try res.json(.{
        .ok = db_ok and cache_ok,
        .version = version.version,
        .db = if (db_ok) "ok" else "err",
        .cache = if (cache_ok) "ok" else "err",
        .sqlite_busy_count = sqlite.sqliteBusyCount(),
        .io_read_bytes = io_bytes.read_bytes,
        .io_write_bytes = io_bytes.write_bytes,
        .fd_count = procstat.fdCount(),
        .handler_threads = app.handler_threads,
        .sqlite_pool = app.sqlite_pool,
        .sqlite_synchronous = app.db.synchronous_snapshot,
        .sqlite_synchronous_all_normal = app.db.synchronous_all_normal,
        .sqlite_synchronous_last_check_unix = app.db.synchronous_last_check_unix,
        .tls_version = "TLSv1.2",
        .tls_cipher_suites = &[_][]const u8{
            "ECDHE-RSA-AES128-GCM-SHA256",
            "ECDHE-RSA-AES256-GCM-SHA384",
            "ECDHE-RSA-CHACHA20-POLY1305-SHA256",
        },
        .tls_curves = &[_][]const u8{
            "x25519",
            "secp256r1",
        },
        .tls_renegotiation = "disabled",
        .tls_rsa_keyx = "disabled",
    }, .{});
}

pub fn syncCheck(app: *App, _: *httpz.Request, res: *httpz.Response) !void {
    app.db.refreshSynchronousSnapshot();
    try res.json(.{
        .sqlite_synchronous = app.db.synchronous_snapshot,
        .sqlite_synchronous_all_normal = app.db.synchronous_all_normal,
        .sqlite_synchronous_last_check_unix = app.db.synchronous_last_check_unix,
    }, .{});
}

fn checkDb(app: *App) bool {
    var lease = app.db.acquire() catch return false;
    defer lease.deinit();
    const conn = lease.conn;
    var stmt = conn.prepare("SELECT 1;") catch return false;
    defer stmt.finalize();
    _ = stmt.step() catch return false;
    return true;
}

fn checkCache(app: *App) bool {
    app.cache.set("healthcheck", "1", 1) catch return false;
    const got = app.cache.get("healthcheck", app.allocator) catch return false;
    const value = got orelse return false;
    defer app.allocator.free(value);
    return std.mem.eql(u8, value, "1");
}

fn extractToken(req: *httpz.Request) ?[]const u8 {
    if (req.header("authorization")) |auth_hdr| {
        if (auth_hdr.len >= 7 and std.ascii.startsWithIgnoreCase(auth_hdr, "Bearer ")) {
            const key = std.mem.trim(u8, auth_hdr[7..], " ");
            if (key.len > 0) return key;
        }
    }
    if (req.header("x-api-key")) |key_hdr| {
        const key = std.mem.trim(u8, key_hdr, " ");
        if (key.len > 0) return key;
    }
    return null;
}

fn setSessionCookie(app: *const App, res: *httpz.Response, value: []const u8, max_age: i32) !void {
    try res.setCookie(app.users_cookie.cookie_name, value, .{
        .path = app.users_cookie.cookie_path,
        .domain = app.users_cookie.cookie_domain orelse "",
        .max_age = max_age,
        .secure = app.users_cookie.cookie_secure,
        .http_only = true,
        .same_site = switch (app.users_cookie.cookie_same_site) {
            .lax => .lax,
            .strict => .strict,
            .none => .none,
        },
    });
}

fn setCsrfCookie(app: *const App, res: *httpz.Response, value: []const u8, max_age: i32) !void {
    try res.setCookie(app.users_cookie.csrf_cookie_name, value, .{
        .path = app.users_cookie.cookie_path,
        .domain = app.users_cookie.cookie_domain orelse "",
        .max_age = max_age,
        .secure = app.users_cookie.cookie_secure,
        .http_only = false,
        .same_site = switch (app.users_cookie.cookie_same_site) {
            .lax => .lax,
            .strict => .strict,
            .none => .none,
        },
    });
}

fn extractUserSession(app: *const App, req: *httpz.Request) ?z_server_users.ExtractedSession {
    const cookie_val = if (app.users_cookie.cookie_enabled)
        req.cookies().get(app.users_cookie.cookie_name)
    else
        null;
    return z_server_users.selectSessionToken(req.header("authorization"), cookie_val);
}

fn isMutatingMethod(method: httpz.Method) bool {
    return switch (method) {
        .POST, .PUT, .PATCH, .DELETE => true,
        else => false,
    };
}

fn verifyRequestCsrf(app: *const App, req: *httpz.Request, session_token: []const u8) bool {
    const users_ptr = app.users orelse return false;
    const cookie_val = req.cookies().get(app.users_cookie.csrf_cookie_name) orelse return false;
    const header_val = req.header(app.users_cookie.csrf_header_name) orelse return false;
    return z_server_users.verifyCsrfToken(cookie_val, header_val, session_token, &users_ptr.session_pepper);
}

fn sendCsrfForbidden(res: *httpz.Response) !void {
    res.status = 403;
    try res.json(.{ .@"error" = "csrf_invalid" }, .{});
}

fn sendUnauthorized(res: *httpz.Response, msg: []const u8) !void {
    res.status = 401;
    res.header("WWW-Authenticate", "Bearer realm=\"z-server\"");
    try res.json(.{ .@"error" = msg }, .{});
}

pub fn wrapAuth(comptime required_scope: []const u8, comptime target: fn (*App, *httpz.Request, *httpz.Response) anyerror!void) fn (*App, *httpz.Request, *httpz.Response) anyerror!void {
    const Wrapper = struct {
        fn handle(app_ptr: *App, req: *httpz.Request, res: *httpz.Response) anyerror!void {
            if (app_ptr.auth == null and app_ptr.jwt_auth == null and app_ptr.users == null) {
                return target(app_ptr, req, res);
            }

            const require_https = (app_ptr.auth != null and app_ptr.auth.?.options.require_https) or
                (app_ptr.jwt_auth != null and app_ptr.jwt_auth.?.options.require_https);

            if (require_https) {
                const proto = req.header("x-forwarded-proto") orelse "";
                if (!std.ascii.eqlIgnoreCase(proto, "https")) {
                    res.status = 403;
                    try res.json(.{ .@"error" = "https required" }, .{});
                    return;
                }
            }

            var from_cookie = false;
            const token = extractToken(req) orelse blk: {
                if (app_ptr.users != null and app_ptr.users_cookie.cookie_enabled) {
                    if (req.cookies().get(app_ptr.users_cookie.cookie_name)) |cval| {
                        const trimmed = std.mem.trim(u8, cval, " \t\r\n");
                        if (trimmed.len > 0) {
                            from_cookie = true;
                            break :blk trimmed;
                        }
                    }
                }
                if (app_ptr.auth != null) {
                    _ = z_server_auth.metrics.missing.fetchAdd(1, .monotonic);
                }
                return sendUnauthorized(res, "missing or invalid authorization header");
            };

            const is_api_key = !from_cookie and (std.mem.startsWith(u8, token, "zs_live_") or std.mem.startsWith(u8, token, "zs_test_"));
            const is_session = from_cookie or std.mem.startsWith(u8, token, "zs_sess_");

            if (is_api_key) {
                const auth_ptr = app_ptr.auth orelse return sendUnauthorized(res, "unauthorized");

                const ctx = (try auth_ptr.validate(token, res.arena)) orelse return sendUnauthorized(res, "unauthorized");

                if (ctx.ip_allowlist.len > 0) {
                    const client_ip = z_server_auth.getClientIp(req, auth_ptr.options.trusted_proxies);
                    if (!z_server_auth.checkAllowlist(ctx.ip_allowlist, client_ip)) {
                        res.status = 403;
                        try res.json(.{ .@"error" = "ip_not_allowed" }, .{});
                        return;
                    }
                }

                if (!ctx.hasScope(required_scope)) {
                    res.status = 403;
                    try res.json(.{ .@"error" = "insufficient permissions" }, .{});
                    return;
                }
            } else if (is_session) {
                const users_ptr = app_ptr.users orelse return sendUnauthorized(res, "unauthorized");

                var ctx = (try users_ptr.validateSession(token)) orelse return sendUnauthorized(res, "unauthorized");
                ctx.deinit(users_ptr.allocator);

                if (from_cookie and app_ptr.users_cookie.csrf_enabled and isMutatingMethod(req.method)) {
                    if (!verifyRequestCsrf(app_ptr, req, token)) {
                        return sendCsrfForbidden(res);
                    }
                }
            } else {
                const jwt_ptr = app_ptr.jwt_auth orelse return sendUnauthorized(res, "unauthorized");

                const claims = (try jwt_ptr.validate(token, res.arena)) orelse return sendUnauthorized(res, "unauthorized");

                if (!claims.hasScope(required_scope)) {
                    res.status = 403;
                    try res.json(.{ .@"error" = "insufficient permissions" }, .{});
                    return;
                }
            }

            return target(app_ptr, req, res);
        }
    };
    return Wrapper.handle;
}
