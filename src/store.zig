const std = @import("std");

const Secret = @import("secret.zig").Secret;

const testing = std.testing;

pub const StoreError = error{
    ReadError,
    NotImplemented,
};

const ReadIntoResult = union(enum) {
    written: usize,
    buffer_too_small: usize,
};

pub const Store = struct {
    pub fn read(self: *Store, key: []const u8) StoreError!Secret {
        _ = self;
        _ = key;
        return error.NotImplemented;
    }

    pub fn readInto(self: *Store, key: []const u8, out: []u8) StoreError!ReadIntoResult {
        var secret = try self.read(key);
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
