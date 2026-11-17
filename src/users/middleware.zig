const std = @import("std");

pub fn extractBearerToken(auth_header: ?[]const u8) ?[]const u8 {
    if (auth_header) |hdr| {
        if (hdr.len >= 7 and std.ascii.startsWithIgnoreCase(hdr, "Bearer ")) {
            const token = std.mem.trim(u8, hdr[7..], " \t\r\n");
            if (token.len > 0) return token;
        }
    }
    return null;
}
