const std = @import("std");

const testing = std.testing;

pub const Secret = struct {
    data: []const u8,
    origin: *const anyopaque,
    release: *const fn (*const anyopaque) void,

    pub fn init(
        data: []const u8,
        origin: *const anyopaque,
        release_fn: *const fn (*const anyopaque) void,
    ) Secret {
        return .{
            .data = data,
            .origin = origin,
            .release = release_fn,
        };
    }

    pub fn bytes(self: *const Secret) []const u8 {
        return self.data;
    }

    pub fn deinit(self: *Secret) void {
        self.release(self.origin);
    }
};

fn release_test(p: *const anyopaque) void {
    const counter: *u32 = @ptrCast(@alignCast(@constCast(p)));
    counter.* += 1;
}

test "secret calls release fn on deinit" {
    const payload = [_]u8{ 0x41, 0x00, 0xff };
    var counter: u32 = 0;

    var secret = Secret.init(&payload, &counter, &release_test);

    try testing.expectEqual(&payload, secret.bytes());
    try testing.expectEqual(@as(u32, 0), counter);

    secret.deinit();

    try testing.expectEqual(@as(u32, 1), counter);
}
