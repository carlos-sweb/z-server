const std = @import("std");
const httpz = @import("httpz");
const z_server_auth = @import("z_server_auth");
const z_server_jwt = @import("z_server_jwt");
const z_server_cache = @import("z_server_cache");
const ratelimit = @import("ratelimit.zig");
const pkce = @import("pkce.zig");
const auth_code = @import("auth_code.zig");
const authorize = @import("authorize.zig");

pub const Options = struct {
    endpoint_path: []const u8 = "/auth/token",
    refresh_endpoint_path: []const u8 = "/auth/refresh",
    rotate_refresh_on_refresh: bool = true,
    rate_limit_ip_per_min: u32 = 30,
    rate_limit_key_per_min: u32 = 60,
    ttl_seconds: u32 = 900,
    cache: ?*z_server_cache.Cache = null,
    auth_code_enabled: bool = false,
    auth_code_ttl_s: u32 = 120,
    require_pkce: bool = true,
    allow_plain_pkce: bool = false,
};

pub const TokenRequest = struct {
    grant_type: ?[]const u8 = null,
    scope: ?[]const u8 = null,
    api_key: ?[]const u8 = null,
    code: ?[]const u8 = null,
    redirect_uri: ?[]const u8 = null,
    client_id: ?[]const u8 = null,
    client_secret: ?[]const u8 = null,
    code_verifier: ?[]const u8 = null,
};

pub const RefreshRequest = struct {
    refresh_token: ?[]const u8 = null,
};

pub const TokenResponse = struct {
    access_token: []const u8,
    token_type: []const u8 = "Bearer",
    expires_in: u32,
    refresh_token: ?[]const u8 = null,
    scope: []const u8,
};

pub const OAuthError = error{
    InvalidRequest,
    InvalidClient,
    InvalidScope,
    UnsupportedGrantType,
    RateLimited,
};

pub const TokenEndpoint = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    auth: *z_server_auth.Authenticator,
    jwt: *z_server_jwt.Authenticator,
    options: Options,
    limiter: ratelimit.RateLimiter,

    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
        auth: *z_server_auth.Authenticator,
        jwt: *z_server_jwt.Authenticator,
        options: Options,
    ) !TokenEndpoint {
        if (options.auth_code_enabled) {
            try auth_code.initSchema(jwt.pool);
        }
        return TokenEndpoint{
            .allocator = allocator,
            .io = io,
            .auth = auth,
            .jwt = jwt,
            .options = options,
            .limiter = ratelimit.RateLimiter.init(allocator, io, options.cache),
        };
    }

    pub fn deinit(self: *TokenEndpoint) void {
        self.limiter.deinit();
    }

    pub fn handle(self: *TokenEndpoint, req: *httpz.Request, res: *httpz.Response) !void {
        // 1. IP rate limiting
        const client_ip = extractClientIp(req, res.arena);
        const ip_ok = self.limiter.checkAndIncrement(
            .ip,
            client_ip,
            self.options.rate_limit_ip_per_min,
            60,
        ) catch true;
        if (!ip_ok) {
            res.status = 429;
            res.header("Retry-After", "60");
            try res.json(.{ .@"error" = "rate_limited" }, .{});
            return;
        }

        // 2. Parse body (JSON or application/x-www-form-urlencoded)
        var token_req: TokenRequest = .{};
        if (req.body()) |raw_body| {
            const trimmed = std.mem.trim(u8, raw_body, " \t\r\n");
            if (trimmed.len > 0) {
                token_req = parseTokenBody(res.arena, req.header("content-type"), trimmed) catch {
                    res.status = 400;
                    try res.json(.{ .@"error" = "invalid_request" }, .{});
                    return;
                };
            }
        }

        // Dispatch grant_type=authorization_code before API key extraction
        if (token_req.grant_type) |gt| {
            if (std.mem.eql(u8, gt, "authorization_code")) {
                if (!self.options.auth_code_enabled) {
                    res.status = 400;
                    try res.json(.{ .@"error" = "unsupported_grant_type" }, .{});
                    return;
                }
                return self.handleAuthorizationCode(req, res, token_req);
            }
        }

        // 3. Extract API key (Authorization: Bearer <key>, X-API-Key, or body api_key)
        var api_key: ?[]const u8 = null;
        if (req.header("authorization")) |auth_hdr| {
            if (auth_hdr.len >= 7 and std.ascii.startsWithIgnoreCase(auth_hdr, "Bearer ")) {
                const k = std.mem.trim(u8, auth_hdr[7..], " \t\r\n");
                if (k.len > 0) api_key = k;
            }
        }
        if (api_key == null) {
            if (req.header("x-api-key")) |k_hdr| {
                const k = std.mem.trim(u8, k_hdr, " \t\r\n");
                if (k.len > 0) api_key = k;
            }
        }
        if (api_key == null) {
            if (token_req.api_key) |k| {
                const k_trimmed = std.mem.trim(u8, k, " \t\r\n");
                if (k_trimmed.len > 0) api_key = k_trimmed;
            }
        }

        const key = api_key orelse {
            res.status = 401;
            res.header("WWW-Authenticate", "Bearer realm=\"z-server\", error=\"invalid_client\"");
            try res.json(.{ .@"error" = "invalid_client" }, .{});
            return;
        };

        // 4. Validate API key with z_server_auth
        const auth_ctx = (try self.auth.validate(key, res.arena)) orelse {
            res.status = 401;
            res.header("WWW-Authenticate", "Bearer realm=\"z-server\", error=\"invalid_client\"");
            try res.json(.{ .@"error" = "invalid_client" }, .{});
            return;
        };

        // 5. API Key rate limiting
        var key_id_buf: [32]u8 = undefined;
        const key_id_str = std.fmt.bufPrint(&key_id_buf, "{d}", .{auth_ctx.key_id}) catch "0";
        const key_ok = self.limiter.checkAndIncrement(
            .api_key,
            key_id_str,
            self.options.rate_limit_key_per_min,
            60,
        ) catch true;
        if (!key_ok) {
            res.status = 429;
            res.header("Retry-After", "60");
            try res.json(.{ .@"error" = "rate_limited" }, .{});
            return;
        }

        // 6. Validate grant_type (RFC 6749 §4.4.2)
        if (token_req.grant_type) |gt| {
            if (!std.mem.eql(u8, gt, "client_credentials")) {
                res.status = 400;
                try res.json(.{ .@"error" = "unsupported_grant_type" }, .{});
                return;
            }
        }

        // 7. Validate scopes / downscoping (RFC 6749 §4.4.2)
        var granted_scopes: []const u8 = auth_ctx.scopes;
        if (token_req.scope) |req_scope| {
            const trimmed_scope = std.mem.trim(u8, req_scope, " \t\r\n");
            if (trimmed_scope.len > 0) {
                var it = std.mem.tokenizeAny(u8, trimmed_scope, " ,");
                var count: usize = 0;
                while (it.next()) |token| {
                    count += 1;
                    if (!auth_ctx.hasScope(token)) {
                        res.status = 400;
                        try res.json(.{ .@"error" = "invalid_scope" }, .{});
                        return;
                    }
                }
                if (count > 0) {
                    granted_scopes = trimmed_scope;
                }
            }
        }

        // 8. Issue JWT
        const access_token = try self.jwt.issue(
            res.arena,
            auth_ctx.user_id,
            granted_scopes,
            self.options.ttl_seconds,
        );

        // Also issue refresh token
        const refresh_res = try z_server_jwt.createRefreshToken(
            res.arena,
            self.io,
            self.jwt.pool,
            &self.jwt.primary_key,
            auth_ctx.user_id,
            granted_scopes,
        );

        // 9. Respond 200 with RFC 6749 §5.1 headers & body
        res.status = 200;
        res.header("Cache-Control", "no-store");
        res.header("Pragma", "no-cache");
        res.content_type = .JSON;

        const response = TokenResponse{
            .access_token = access_token,
            .token_type = "Bearer",
            .expires_in = self.options.ttl_seconds,
            .refresh_token = try res.arena.dupe(u8, refresh_res.plaintext()),
            .scope = granted_scopes,
        };
        try res.json(response, .{});
    }

    fn handleAuthorizationCode(
        self: *TokenEndpoint,
        req: *httpz.Request,
        res: *httpz.Response,
        token_req: TokenRequest,
    ) !void {
        const code = token_req.code orelse {
            res.status = 400;
            try res.json(.{ .@"error" = "invalid_request" }, .{});
            return;
        };
        const redirect_uri = token_req.redirect_uri orelse {
            res.status = 400;
            try res.json(.{ .@"error" = "invalid_request" }, .{});
            return;
        };

        var client_id = token_req.client_id;
        var client_secret = token_req.client_secret;
        if (extractBasicCredentials(res.arena, req.header("authorization"))) |basic| {
            if (client_id == null) client_id = basic.id;
            if (client_secret == null) client_secret = basic.secret;
        }

        const cid = client_id orelse {
            res.status = 400;
            try res.json(.{ .@"error" = "invalid_request" }, .{});
            return;
        };

        const client = (try auth_code.findClient(res.arena, self.jwt.pool, cid)) orelse {
            res.status = 401;
            try res.json(.{ .@"error" = "invalid_client" }, .{});
            return;
        };
        if (client.disabled) {
            res.status = 401;
            try res.json(.{ .@"error" = "invalid_client" }, .{});
            return;
        }
        if (!client.is_public) {
            const sec = client_secret orelse {
                res.status = 401;
                try res.json(.{ .@"error" = "invalid_client" }, .{});
                return;
            };
            if (!client.verifySecret(sec, &self.jwt.primary_key)) {
                res.status = 401;
                try res.json(.{ .@"error" = "invalid_client" }, .{});
                return;
            }
        }

        const consumed = try auth_code.consumeCode(res.arena, self.jwt.pool, &self.jwt.primary_key, code);
        const claims = switch (consumed) {
            .valid => |c| c,
            .not_found, .reused, .expired => {
                res.status = 400;
                try res.json(.{ .@"error" = "invalid_grant" }, .{});
                return;
            },
        };

        if (!std.mem.eql(u8, claims.client_id, cid) or !std.mem.eql(u8, claims.redirect_uri, redirect_uri)) {
            res.status = 400;
            try res.json(.{ .@"error" = "invalid_grant" }, .{});
            return;
        }

        if (self.options.require_pkce or claims.code_challenge.len > 0) {
            const verifier = token_req.code_verifier orelse {
                res.status = 400;
                try res.json(.{ .@"error" = "invalid_request" }, .{});
                return;
            };
            if (!pkce.verify(claims.code_challenge_method, verifier, claims.code_challenge, self.options.allow_plain_pkce)) {
                res.status = 400;
                try res.json(.{ .@"error" = "invalid_grant" }, .{});
                return;
            }
        }

        const sub = try std.fmt.allocPrint(res.arena, "user:{d}", .{claims.user_id});
        const access_token = try self.jwt.issue(res.arena, sub, claims.scope, self.options.ttl_seconds);
        const refresh_res = try z_server_jwt.createRefreshToken(
            res.arena,
            self.io,
            self.jwt.pool,
            &self.jwt.primary_key,
            sub,
            claims.scope,
        );

        res.status = 200;
        res.header("Cache-Control", "no-store");
        res.header("Pragma", "no-cache");
        res.content_type = .JSON;
        try res.json(TokenResponse{
            .access_token = access_token,
            .token_type = "Bearer",
            .expires_in = self.options.ttl_seconds,
            .refresh_token = try res.arena.dupe(u8, refresh_res.plaintext()),
            .scope = claims.scope,
        }, .{});
    }

    pub fn handleRefresh(self: *TokenEndpoint, req: *httpz.Request, res: *httpz.Response) !void {
        // 1. IP rate limiting (30/min per IP)
        const client_ip = extractClientIp(req, res.arena);
        const ip_ok = self.limiter.checkAndIncrement(
            .ip,
            client_ip,
            self.options.rate_limit_ip_per_min,
            60,
        ) catch true;
        if (!ip_ok) {
            res.status = 429;
            res.header("Retry-After", "60");
            try res.json(.{ .@"error" = "rate_limited" }, .{});
            return;
        }

        // 2. Parse body JSON: {"refresh_token":"<opaque>"}
        const raw_body = req.body() orelse {
            res.status = 400;
            try res.json(.{ .@"error" = "invalid_request" }, .{});
            return;
        };
        const trimmed_body = std.mem.trim(u8, raw_body, " \t\r\n");
        if (trimmed_body.len == 0) {
            res.status = 400;
            try res.json(.{ .@"error" = "invalid_request" }, .{});
            return;
        }
        const parsed = std.json.parseFromSlice(RefreshRequest, res.arena, trimmed_body, .{
            .ignore_unknown_fields = true,
        }) catch {
            res.status = 400;
            try res.json(.{ .@"error" = "invalid_request" }, .{});
            return;
        };
        const rt = parsed.value.refresh_token orelse {
            res.status = 400;
            try res.json(.{ .@"error" = "invalid_request" }, .{});
            return;
        };
        const rt_trimmed = std.mem.trim(u8, rt, " \t\r\n");
        if (rt_trimmed.len == 0 or rt_trimmed.len > 256) {
            res.status = 400;
            try res.json(.{ .@"error" = "invalid_request" }, .{});
            return;
        }

        // 3. Rate limiting per refresh token hash prefix (60/min)
        var hmac_out: [32]u8 = undefined;
        std.crypto.auth.hmac.sha2.HmacSha256.create(&hmac_out, rt_trimmed, &self.jwt.primary_key);
        const hash_hex = std.fmt.bytesToHex(hmac_out, .lower);
        const rt_prefix = hash_hex[0..16];
        const rt_ok = self.limiter.checkAndIncrement(
            .refresh,
            rt_prefix,
            self.options.rate_limit_key_per_min,
            60,
        ) catch true;
        if (!rt_ok) {
            res.status = 429;
            res.header("Retry-After", "60");
            try res.json(.{ .@"error" = "rate_limited" }, .{});
            return;
        }

        // 4. Validate refresh token against refresh_tokens table
        const claims = (try z_server_jwt.validateRefreshToken(
            res.arena,
            self.jwt.pool,
            &self.jwt.primary_key,
            rt_trimmed,
        )) orelse {
            res.status = 401;
            res.header("WWW-Authenticate", "Bearer realm=\"z-server\", error=\"invalid_grant\"");
            try res.json(.{ .@"error" = "invalid_grant" }, .{});
            return;
        };

        // 5. Issue new access token (JWT)
        const access_token = try self.jwt.issue(
            res.arena,
            claims.sub,
            claims.scopes,
            self.options.ttl_seconds,
        );

        // 6. Handle rotation
        var returned_refresh_token: ?[]const u8 = null;
        if (self.options.rotate_refresh_on_refresh) {
            try z_server_jwt.revokeRefreshToken(self.jwt.pool, &self.jwt.primary_key, rt_trimmed);
            const new_rt = try z_server_jwt.createRefreshToken(
                res.arena,
                self.io,
                self.jwt.pool,
                &self.jwt.primary_key,
                claims.sub,
                claims.scopes,
            );
            returned_refresh_token = try res.arena.dupe(u8, new_rt.plaintext());
        } else {
            returned_refresh_token = rt_trimmed;
        }

        // 7. Respond 200 with RFC 6749 §5.1 headers & body
        res.status = 200;
        res.header("Cache-Control", "no-store");
        res.header("Pragma", "no-cache");
        res.content_type = .JSON;

        const response = TokenResponse{
            .access_token = access_token,
            .token_type = "Bearer",
            .expires_in = self.options.ttl_seconds,
            .refresh_token = returned_refresh_token,
            .scope = claims.scopes,
        };
        try res.json(response, .{});
    }
};

fn parseTokenBody(arena: std.mem.Allocator, content_type: ?[]const u8, trimmed: []const u8) !TokenRequest {
    const is_form = if (content_type) |ct| blk: {
        var it = std.mem.splitScalar(u8, ct, ';');
        const media = std.mem.trim(u8, it.next() orelse "", " \t");
        break :blk std.ascii.eqlIgnoreCase(media, "application/x-www-form-urlencoded");
    } else trimmed[0] != '{';

    if (!is_form) {
        const parsed = try std.json.parseFromSlice(TokenRequest, arena, trimmed, .{
            .ignore_unknown_fields = true,
        });
        return parsed.value;
    }

    var out: TokenRequest = .{};
    var it = std.mem.splitScalar(u8, trimmed, '&');
    while (it.next()) |pair| {
        if (pair.len == 0) continue;
        const eq = std.mem.indexOfScalar(u8, pair, '=') orelse continue;
        const k = try authorize.urlDecodeAlloc(arena, pair[0..eq]);
        const v = try authorize.urlDecodeAlloc(arena, pair[eq + 1 ..]);
        if (std.mem.eql(u8, k, "grant_type")) out.grant_type = v
        else if (std.mem.eql(u8, k, "scope")) out.scope = v
        else if (std.mem.eql(u8, k, "api_key")) out.api_key = v
        else if (std.mem.eql(u8, k, "code")) out.code = v
        else if (std.mem.eql(u8, k, "redirect_uri")) out.redirect_uri = v
        else if (std.mem.eql(u8, k, "client_id")) out.client_id = v
        else if (std.mem.eql(u8, k, "client_secret")) out.client_secret = v
        else if (std.mem.eql(u8, k, "code_verifier")) out.code_verifier = v;
    }
    return out;
}

const BasicCreds = struct {
    id: []const u8,
    secret: []const u8,
};

fn extractBasicCredentials(arena: std.mem.Allocator, auth_header: ?[]const u8) ?BasicCreds {
    const hdr = auth_header orelse return null;
    if (hdr.len < 6 or !std.ascii.startsWithIgnoreCase(hdr, "Basic ")) return null;
    const b64 = std.mem.trim(u8, hdr[6..], " \t\r\n");
    if (b64.len == 0) return null;
    const dec_len = std.base64.standard.Decoder.calcSizeForSlice(b64) catch return null;
    const dec = arena.alloc(u8, dec_len) catch return null;
    std.base64.standard.Decoder.decode(dec, b64) catch return null;
    const colon = std.mem.indexOfScalar(u8, dec, ':') orelse return null;
    return .{
        .id = dec[0..colon],
        .secret = dec[colon + 1 ..],
    };
}

pub fn extractClientIp(req: *httpz.Request, arena: std.mem.Allocator) []const u8 {
    if (req.header("x-forwarded-for")) |xff| {
        var it = std.mem.splitScalar(u8, xff, ',');
        if (it.next()) |first| {
            const trimmed = std.mem.trim(u8, first, " \t\r\n");
            if (trimmed.len > 0) {
                // If it contains a single colon (IPv4:port), strip port
                if (std.mem.lastIndexOfScalar(u8, trimmed, ':')) |colon| {
                    if (std.mem.indexOfScalar(u8, trimmed, ':') == colon) {
                        return trimmed[0..colon];
                    }
                }
                return trimmed;
            }
        }
    }

    switch (req.address) {
        .ip4 => |ip4| {
            return std.fmt.allocPrint(arena, "{d}.{d}.{d}.{d}", .{
                ip4.bytes[0], ip4.bytes[1], ip4.bytes[2], ip4.bytes[3],
            }) catch "127.0.0.1";
        },
        .ip6 => |ip6| {
            var buf: [64]u8 = undefined;
            const str = std.fmt.bufPrint(&buf, "{}", .{ip6}) catch return "::1";
            return arena.dupe(u8, str) catch "::1";
        },
    }
}
