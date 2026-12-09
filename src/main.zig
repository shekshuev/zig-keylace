const std = @import("std");
const Io = std.Io;

const zig_keylace = @import("zig_keylace");

pub fn main(init: std.process.Init) !void {
    _ = init;
    std.debug.print("All your {s} are belong to us.\n", .{"codebase"});
}
