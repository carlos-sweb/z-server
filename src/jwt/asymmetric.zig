const std = @import("std");

pub const Ed25519 = std.crypto.sign.Ed25519;
pub const EcdsaP256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;

pub const Algorithm = enum {
    HS256,
    EdDSA,
    ES256,

    pub fn fromStr(s: []const u8) ?Algorithm {
        if (std.ascii.eqlIgnoreCase(s, "HS256")) return .HS256;
        if (std.ascii.eqlIgnoreCase(s, "EdDSA")) return .EdDSA;
        if (std.ascii.eqlIgnoreCase(s, "ES256")) return .ES256;
        return null;
    }

    pub fn name(self: Algorithm) []const u8 {
        return switch (self) {
            .HS256 => "HS256",
            .EdDSA => "EdDSA",
            .ES256 => "ES256",
        };
    }
};

pub const AsymmetricSigner = struct {
    alg: Algorithm,
    kid: []const u8,
    eddsa_kp: ?Ed25519.KeyPair = null,
    es256_kp: ?EcdsaP256.KeyPair = null,

    pub fn fromSeed(alg: Algorithm, kid: []const u8, seed: [32]u8) !AsymmetricSigner {
        return switch (alg) {
            .EdDSA => .{
                .alg = .EdDSA,
                .kid = kid,
                .eddsa_kp = try Ed25519.KeyPair.generateDeterministic(seed),
            },
            .ES256 => .{
                .alg = .ES256,
                .kid = kid,
                .es256_kp = try EcdsaP256.KeyPair.generateDeterministic(seed),
            },
            .HS256 => error.InvalidAsymmetricAlgorithm,
        };
    }

    pub fn signB64(self: *const AsymmetricSigner, arena: std.mem.Allocator, signing_input: []const u8) ![]u8 {
        const enc = std.base64.url_safe_no_pad.Encoder;
        switch (self.alg) {
            .EdDSA => {
                const kp = self.eddsa_kp orelse return error.MissingKey;
                const sig = try kp.sign(signing_input, null);
                const sig_bytes = sig.toBytes();
                const out = try arena.alloc(u8, enc.calcSize(sig_bytes.len));
                _ = enc.encode(out, &sig_bytes);
                return out;
            },
            .ES256 => {
                const kp = self.es256_kp orelse return error.MissingKey;
                const sig = try kp.sign(signing_input, null);
                const sig_bytes = sig.toBytes(); // 64 bytes (r || s) per RFC 7518 §3.4
                const out = try arena.alloc(u8, enc.calcSize(sig_bytes.len));
                _ = enc.encode(out, &sig_bytes);
                return out;
            },
            .HS256 => return error.InvalidAsymmetricAlgorithm,
        }
    }

    pub fn verifyB64(self: *const AsymmetricSigner, signing_input: []const u8, sig_b64: []const u8) bool {
        const dec = std.base64.url_safe_no_pad.Decoder;
        switch (self.alg) {
            .EdDSA => {
                const kp = self.eddsa_kp orelse return false;
                if (sig_b64.len != 86) return false;
                var sig_bytes: [64]u8 = undefined;
                dec.decode(&sig_bytes, sig_b64) catch return false;
                const sig = Ed25519.Signature.fromBytes(sig_bytes);
                sig.verify(signing_input, kp.public_key) catch return false;
                return true;
            },
            .ES256 => {
                const kp = self.es256_kp orelse return false;
                if (sig_b64.len != 86) return false;
                var sig_bytes: [64]u8 = undefined;
                dec.decode(&sig_bytes, sig_b64) catch return false;
                const sig = EcdsaP256.Signature.fromBytes(sig_bytes);
                sig.verify(signing_input, kp.public_key) catch return false;
                return true;
            },
            .HS256 => return false,
        }
    }

    pub fn toJwksJson(self: *const AsymmetricSigner, arena: std.mem.Allocator) ![]u8 {
        const enc = std.base64.url_safe_no_pad.Encoder;
        switch (self.alg) {
            .EdDSA => {
                const kp = self.eddsa_kp orelse return try arena.dupe(u8, "{\"keys\":[]}");
                const pub_bytes = kp.public_key.toBytes();
                var x_b64: [43]u8 = undefined;
                _ = enc.encode(&x_b64, &pub_bytes);
                return std.json.Stringify.valueAlloc(arena, .{
                    .keys = &.{.{
                        .kty = "OKP",
                        .crv = "Ed25519",
                        .use = "sig",
                        .alg = "EdDSA",
                        .kid = self.kid,
                        .x = x_b64[0..],
                    }},
                }, .{});
            },
            .ES256 => {
                const kp = self.es256_kp orelse return try arena.dupe(u8, "{\"keys\":[]}");
                const sec1 = kp.public_key.toUncompressedSec1(); // 0x04 || x(32) || y(32)
                var x_b64: [43]u8 = undefined;
                var y_b64: [43]u8 = undefined;
                _ = enc.encode(&x_b64, sec1[1..33]);
                _ = enc.encode(&y_b64, sec1[33..65]);
                return std.json.Stringify.valueAlloc(arena, .{
                    .keys = &.{.{
                        .kty = "EC",
                        .crv = "P-256",
                        .use = "sig",
                        .alg = "ES256",
                        .kid = self.kid,
                        .x = x_b64[0..],
                        .y = y_b64[0..],
                    }},
                }, .{});
            },
            .HS256 => return try arena.dupe(u8, "{\"keys\":[]}"),
        }
    }
};
