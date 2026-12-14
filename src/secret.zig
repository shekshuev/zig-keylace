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
