const std = @import("std");

pub const SessionTransport = enum {
    bearer,
    cookie,
};

pub const ExtractedSession = struct {
    token: []const u8,
    source: SessionTransport,
};

pub fn extractBearerToken(auth_header: ?[]const u8) ?[]const u8 {
    if (auth_header) |hdr| {
        if (hdr.len >= 7 and std.ascii.startsWithIgnoreCase(hdr, "Bearer ")) {
            const token = std.mem.trim(u8, hdr[7..], " \t\r\n");
            if (token.len > 0) return token;
        }
    }
    return null;
}

pub fn selectSessionToken(auth_header: ?[]const u8, cookie_value: ?[]const u8) ?ExtractedSession {
    if (extractBearerToken(auth_header)) |tok| {
        if (std.mem.startsWith(u8, tok, "zs_sess_")) {
            return .{ .token = tok, .source = .bearer };
        }
    }
    if (cookie_value) |cval| {
        const trimmed = std.mem.trim(u8, cval, " \t\r\n");
        if (std.mem.startsWith(u8, trimmed, "zs_sess_")) {
            return .{ .token = trimmed, .source = .cookie };
        }
    }
    return null;
}
