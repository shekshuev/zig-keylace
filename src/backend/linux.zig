const std = @import("std");

const errors = @import("../errors.zig");
const Secret = @import("../secret.zig").Secret;

pub fn read(namespace: []const u8, key: []const u8) errors.LookupError!Secret {
    _ = namespace;
    _ = key;
    return errors.LookupError.BackendFailure;
}

pub fn write(namespace: []const u8, key: []const u8, value: []const u8) errors.BackendError!void {
    _ = namespace;
    _ = key;
    _ = value;
    return errors.BackendError.BackendFailure;
}

pub fn remove(namespace: []const u8, key: []const u8) errors.LookupError!void {
    _ = namespace;
    _ = key;
    return errors.LookupError.BackendFailure;
}
