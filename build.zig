const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const mod = b.addModule("keylace", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
    });

    if (target.result.os.tag == .macos) {
        mod.linkFramework("Security", .{});
        mod.linkFramework("CoreFoundation", .{});
    }

    if (target.result.os.tag == .linux) {
        mod.linkSystemLibrary("libsecret-1", .{});
        mod.link_libc = true;
    }

    const mod_tests = b.addTest(.{
        .root_module = mod,
    });

    const run_mod_tests = b.addRunArtifact(mod_tests);

    const test_step = b.step("test", "Run tests");
    test_step.dependOn(&run_mod_tests.step);
}
