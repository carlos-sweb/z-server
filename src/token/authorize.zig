const std = @import("std");
const httpz = @import("httpz");
const pkce = @import("pkce.zig");
const auth_code = @import("auth_code.zig");

pub const AuthorizeParams = struct {
    response_type: ?[]const u8 = null,
    client_id: ?[]const u8 = null,
    redirect_uri: ?[]const u8 = null,
    scope: ?[]const u8 = null,
    state: ?[]const u8 = null,
    code_challenge: ?[]const u8 = null,
    code_challenge_method: ?[]const u8 = null,
    decision: ?[]const u8 = null,
};

pub const ValidateResult = union(enum) {
    ok: struct {
        client: auth_code.OAuthClient,
        redirect_uri: []const u8,
        scope: []const u8,
        state: ?[]const u8,
        code_challenge: []const u8,
        code_challenge_method: []const u8,
    },
    /// Invalid client_id or redirect_uri -> MUST NOT redirect (RFC 6749 §4.1.2.1)
    bad_client_or_redirect: []const u8,
    /// Valid client_id + redirect_uri, but other OAuth error -> redirect with ?error=...
    redirect_error: struct {
        redirect_uri: []const u8,
        err_code: []const u8,
        state: ?[]const u8,
    },
};

pub fn validateAuthorizeRequest(
    arena: std.mem.Allocator,
    pool: anytype,
    params: AuthorizeParams,
    require_pkce: bool,
    allow_plain_pkce: bool,
) !ValidateResult {
    const client_id = params.client_id orelse return .{ .bad_client_or_redirect = "missing client_id" };
    const redirect_uri = params.redirect_uri orelse return .{ .bad_client_or_redirect = "missing redirect_uri" };

    const client = (try auth_code.findClient(arena, pool, client_id)) orelse
        return .{ .bad_client_or_redirect = "unknown client_id" };

    if (client.disabled) {
        return .{ .bad_client_or_redirect = "client disabled" };
    }
    if (!client.isRedirectUriAllowed(redirect_uri)) {
        return .{ .bad_client_or_redirect = "invalid redirect_uri" };
    }

    const rt = params.response_type orelse {
        return .{ .redirect_error = .{ .redirect_uri = redirect_uri, .err_code = "invalid_request", .state = params.state } };
    };
    if (!std.mem.eql(u8, rt, "code")) {
        return .{ .redirect_error = .{ .redirect_uri = redirect_uri, .err_code = "unsupported_response_type", .state = params.state } };
    }

    const granted_scope = client.validateRequestedScopes(params.scope) orelse {
        return .{ .redirect_error = .{ .redirect_uri = redirect_uri, .err_code = "invalid_scope", .state = params.state } };
    };

    const method = params.code_challenge_method orelse if (require_pkce) "" else "S256";
    const challenge = params.code_challenge orelse if (require_pkce) "" else "";

    if (require_pkce or challenge.len > 0) {
        if (std.mem.eql(u8, method, "S256")) {
            if (challenge.len != pkce.S256_CHALLENGE_LEN or !pkce.isValidCodeChallenge(challenge)) {
                return .{ .redirect_error = .{ .redirect_uri = redirect_uri, .err_code = "invalid_request", .state = params.state } };
            }
        } else if (allow_plain_pkce and std.mem.eql(u8, method, "plain")) {
            if (!pkce.isValidCodeVerifier(challenge)) {
                return .{ .redirect_error = .{ .redirect_uri = redirect_uri, .err_code = "invalid_request", .state = params.state } };
            }
        } else {
            return .{ .redirect_error = .{ .redirect_uri = redirect_uri, .err_code = "invalid_request", .state = params.state } };
        }
    }

    return .{ .ok = .{
        .client = client,
        .redirect_uri = redirect_uri,
        .scope = granted_scope,
        .state = params.state,
        .code_challenge = challenge,
        .code_challenge_method = if (method.len > 0) method else "S256",
    } };
}

pub fn buildRedirectLocation(
    arena: std.mem.Allocator,
    redirect_uri: []const u8,
    key: []const u8,
    val: []const u8,
    state: ?[]const u8,
) ![]u8 {
    const sep: u8 = if (std.mem.indexOfScalar(u8, redirect_uri, '?') != null) '&' else '?';
    if (state) |st| {
        if (st.len > 0) {
            return std.fmt.allocPrint(arena, "{s}{c}{s}={s}&state={s}", .{ redirect_uri, sep, key, val, st });
        }
    }
    return std.fmt.allocPrint(arena, "{s}{c}{s}={s}", .{ redirect_uri, sep, key, val });
}

pub fn sendRedirect(res: *httpz.Response, location: []const u8) void {
    res.status = 302;
    res.header("Location", location);
    res.header("Cache-Control", "no-store");
}

pub fn parseQueryParams(req: *httpz.Request) !AuthorizeParams {
    const qs = try req.query();
    return .{
        .response_type = qs.get("response_type"),
        .client_id = qs.get("client_id"),
        .redirect_uri = qs.get("redirect_uri"),
        .scope = qs.get("scope"),
        .state = qs.get("state"),
        .code_challenge = qs.get("code_challenge"),
        .code_challenge_method = qs.get("code_challenge_method"),
    };
}

pub fn parseBodyParams(arena: std.mem.Allocator, req: *httpz.Request) !AuthorizeParams {
    const raw = req.body() orelse return .{};
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len == 0) return .{};

    if (trimmed[0] == '{') {
        const parsed = try std.json.parseFromSlice(AuthorizeParams, arena, trimmed, .{ .ignore_unknown_fields = true });
        return parsed.value;
    }

    var out: AuthorizeParams = .{};
    var it = std.mem.splitScalar(u8, trimmed, '&');
    while (it.next()) |pair| {
        if (pair.len == 0) continue;
        const eq = std.mem.indexOfScalar(u8, pair, '=') orelse continue;
        const k = try urlDecodeAlloc(arena, pair[0..eq]);
        const v = try urlDecodeAlloc(arena, pair[eq + 1 ..]);
        if (std.mem.eql(u8, k, "response_type")) out.response_type = v
        else if (std.mem.eql(u8, k, "client_id")) out.client_id = v
        else if (std.mem.eql(u8, k, "redirect_uri")) out.redirect_uri = v
        else if (std.mem.eql(u8, k, "scope")) out.scope = v
        else if (std.mem.eql(u8, k, "state")) out.state = v
        else if (std.mem.eql(u8, k, "code_challenge")) out.code_challenge = v
        else if (std.mem.eql(u8, k, "code_challenge_method")) out.code_challenge_method = v
        else if (std.mem.eql(u8, k, "decision")) out.decision = v;
    }
    return out;
}

pub fn urlDecodeAlloc(arena: std.mem.Allocator, input: []const u8) ![]u8 {
    var out = try arena.alloc(u8, input.len);
    var j: usize = 0;
    var i: usize = 0;
    while (i < input.len) {
        if (input[i] == '+') {
            out[j] = ' ';
            j += 1;
            i += 1;
        } else if (input[i] == '%' and i + 2 < input.len) {
            const hi = std.fmt.charToDigit(input[i + 1], 16) catch {
                out[j] = input[i];
                j += 1;
                i += 1;
                continue;
            };
            const lo = std.fmt.charToDigit(input[i + 2], 16) catch {
                out[j] = input[i];
                j += 1;
                i += 1;
                continue;
            };
            out[j] = (hi << 4) | lo;
            j += 1;
            i += 3;
        } else {
            out[j] = input[i];
            j += 1;
            i += 1;
        }
    }
    return out[0..j];
}

pub fn renderConsentHtml(
    arena: std.mem.Allocator,
    client_name: []const u8,
    client_id: []const u8,
    redirect_uri: []const u8,
    scope: []const u8,
    state: ?[]const u8,
    code_challenge: []const u8,
    code_challenge_method: []const u8,
    csrf_token: ?[]const u8,
) ![]u8 {
    const st = state orelse "";
    const ct = csrf_token orelse "";
    return std.fmt.allocPrint(
        arena,
        \\<!doctype html>
        \\<html lang="en">
        \\<head><meta charset="utf-8"><title>Authorize {s}</title></head>
        \\<body style="font-family:system-ui,sans-serif;max-width:420px;margin:48px auto;padding:20px;">
        \\  <h2>Authorize application</h2>
        \\  <p><strong>{s}</strong> requests access with scope: <code>{s}</code></p>
        \\  <form method="POST" action="/auth/authorize">
        \\    <input type="hidden" name="response_type" value="code">
        \\    <input type="hidden" name="client_id" value="{s}">
        \\    <input type="hidden" name="redirect_uri" value="{s}">
        \\    <input type="hidden" name="scope" value="{s}">
        \\    <input type="hidden" name="state" value="{s}">
        \\    <input type="hidden" name="code_challenge" value="{s}">
        \\    <input type="hidden" name="code_challenge_method" value="{s}">
        \\    <input type="hidden" name="csrf_token" value="{s}">
        \\    <button type="submit" name="decision" value="approve">Approve</button>
        \\    <button type="submit" name="decision" value="deny">Deny</button>
        \\  </form>
        \\</body>
        \\</html>
    ,
        .{ client_name, client_name, scope, client_id, redirect_uri, scope, st, code_challenge, code_challenge_method, ct },
    );
}
