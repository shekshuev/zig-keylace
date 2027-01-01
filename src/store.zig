const builtin = @import("builtin");
const std = @import("std");

const linux = @import("backend/linux.zig");
const macos = @import("backend/macos.zig");
const windows = @import("backend/windows.zig");
const errors = @import("errors.zig");
const Secret = @import("secret.zig").Secret;

const testing = std.testing;

const platformErrorMsg = "this operation system not supported";

const readPlatform = switch (builtin.os.tag) {
    .macos => macos.read,
    .linux => linux.read,
    .windows => windows.read,
    else => @compileError(platformErrorMsg),
};

const writePlatform = switch (builtin.os.tag) {
    .macos => macos.write,
    .linux => linux.write,
    .windows => windows.write,
    else => @compileError(platformErrorMsg),
};

const removePlatform = switch (builtin.os.tag) {
    .macos => macos.remove,
    .linux => linux.remove,
    .windows => windows.remove,
    else => @compileError(platformErrorMsg),
};

pub const ReadIntoResult = union(enum) {
    written: usize,
    buffer_too_small: usize,
};

pub const Store = struct {
    namespace: []const u8,

    pub fn init(namespace: []const u8) errors.InitError!Store {
        try validateString(namespace);
        return .{
            .namespace = namespace,
        };
    }

    pub fn read(self: *Store, key: []const u8) errors.ReadError!Secret {
        try validateString(key);
        return readPlatform(self.namespace, key);
    }

    pub fn readInto(self: *Store, key: []const u8, out: []u8) errors.ReadError!ReadIntoResult {
        return readIntoWith(self, key, out);
    }

    pub fn write(self: *Store, key: []const u8, value: []const u8) errors.WriteError!void {
        try validateString(key);
        return writePlatform(self.namespace, key, value);
    }

    pub fn remove(self: *Store, key: []const u8) errors.RemoveError!void {
        try validateString(key);
        return removePlatform(self.namespace, key);
    }

    fn validateString(input: []const u8) errors.InitError!void {
        if (input.len == 0 or !std.unicode.utf8ValidateSlice(input) or std.mem.findScalar(u8, input, 0) != null) {
            return error.InvalidIdentifier;
        }
    }

    fn readIntoWith(reader: anytype, key: []const u8, out: []u8) errors.ReadError!ReadIntoResult {
        var secret = try reader.read(key);
        defer secret.deinit();
        return copy(secret.bytes(), out);
    }

    fn copy(value: []const u8, out: []u8) ReadIntoResult {
        if (value.len > out.len) {
            return .{
                .buffer_too_small = value.len,
            };
        }
        @memcpy(out[0..value.len], value);
        return .{
            .written = value.len,
        };
    }
};

test "copy fits requested size" {
    const target = [_]u8{ 0x01, 0x02, 0x03 };
    var buffer = [_]u8{ 0x00, 0x00, 0x00 };

    const result = Store.copy(&target, &buffer);

    try testing.expectEqual(.written, std.meta.activeTag(result));
    try testing.expectEqual(3, result.written);
    try testing.expectEqualSlices(u8, &target, &buffer);
}

test "copy leaves a too small buffer untouched" {
    const target = [_]u8{ 0x01, 0x02, 0x03 };
    var buffer = [_]u8{ 0x00, 0x00 };

    const result = Store.copy(&target, &buffer);

    try testing.expectEqual(.buffer_too_small, std.meta.activeTag(result));
    try testing.expectEqual(3, result.buffer_too_small);
    try testing.expectEqualSlices(u8, &buffer, &[_]u8{ 0x00, 0x00 });
}

test "readInto releases the secret when the buffer is too small" {
    const MockReader = struct {
        payload: []const u8,
        release_count: *usize,

        fn read(self: *const @This(), _: []const u8) errors.ReadError!Secret {
            return Secret.init(self.payload, self.release_count, release);
        }

        fn release(origin: *const anyopaque) void {
            const count: *usize = @ptrCast(@alignCast(@constCast(origin)));
            count.* += 1;
        }
    };

    const payload = [_]u8{ 0x41, 0x00, 0xff };
    var release_count: usize = 0;
    const reader = MockReader{ .payload = &payload, .release_count = &release_count };
    const original_buffer = [_]u8{ 0xaa, 0xbb };
    var buffer = original_buffer;

    const result = try Store.readIntoWith(&reader, "test", &buffer);

    try testing.expectEqual(.buffer_too_small, std.meta.activeTag(result));
    try testing.expectEqual(payload.len, result.buffer_too_small);
    try testing.expectEqualSlices(u8, &original_buffer, &buffer);
    try testing.expectEqual(@as(usize, 1), release_count);
}

test "store raises InvalidIdentifier on key with zero byte" {
    var store: Store = try Store.init("com.test.namespace");
    try testing.expectError(error.InvalidIdentifier, store.read("abc\x00def"));
}

test "store raises InvalidIdentifier on empty key" {
    var store: Store = try Store.init("com.test.namespace");
    try testing.expectError(error.InvalidIdentifier, store.read(""));
}

test "store raises InvalidIdentifier on empty namespace" {
    try testing.expectError(error.InvalidIdentifier, Store.init(""));
}
