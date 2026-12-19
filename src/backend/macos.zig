const Secret = @import("../secret.zig").Secret;

pub fn read(namespace: []const u8, key: []const u8) error{NotImplemented}!Secret {
    _ = namespace;
    _ = key;
    return error.NotImplemented;
}
