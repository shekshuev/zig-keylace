const std = @import("std");
const builtin = @import("builtin");

const errors = @import("../errors.zig");
const Secret = @import("../secret.zig").Secret;

const SecretSchemaFlags = enum(c_int) {
    none = 0,
    dont_match_name = 1 << 1,
};

const SecretSchemaAttributeType = enum(c_int) {
    string = 0,
    integer = 1,
    boolean = 2,
};

const SecretSchemaAttribute = extern struct {
    name: ?[*:0]const u8,
    type: SecretSchemaAttributeType,
};

const SecretSchema = extern struct {
    name: [*:0]const u8,
    flags: SecretSchemaFlags,
    attributes: [32]SecretSchemaAttribute,
    reserved: c_int = 0,
    reserved1: ?*anyopaque = null,
    reserved2: ?*anyopaque = null,
    reserved3: ?*anyopaque = null,
    reserved4: ?*anyopaque = null,
    reserved5: ?*anyopaque = null,
    reserved6: ?*anyopaque = null,
    reserved7: ?*anyopaque = null,
};

const GError = extern struct {
    domain: u32,
    code: c_int,
    message: [*:0]const u8,
};

const GCancellable = opaque {};
const SecretValue = opaque {};
const GHashTable = opaque {};
const GQuark = u32;
const GHashFunc = *const fn (*const anyopaque) callconv(.c) c_uint;
const GEqualFunc = *const fn (*const anyopaque, *const anyopaque) callconv(.c) c_int;
const GDestroyNotify = *const fn (*anyopaque) callconv(.c) void;

extern "c" fn secret_password_storev_binary_sync(
    schema: *const SecretSchema,
    attributes: *GHashTable,
    collection: ?[*:0]const u8,
    label: [*:0]const u8,
    value: *SecretValue,
    cancellable: ?*GCancellable,
    err: *?*GError,
) c_int;

extern "c" fn secret_password_lookupv_binary_sync(
    schema: *const SecretSchema,
    attributes: *GHashTable,
    cancellable: ?*GCancellable,
    err: *?*GError,
) ?*SecretValue;

extern "c" fn secret_password_clearv_sync(
    schema: *const SecretSchema,
    attributes: *GHashTable,
    cancellable: ?*GCancellable,
    err: *?*GError,
) c_int;

extern "c" fn g_error_free(err: *GError) void;
extern "c" fn secret_value_new(secret: [*]const u8, length: isize, content_type: [*:0]const u8) *SecretValue;
extern "c" fn secret_value_get(value: *SecretValue, length: *usize) [*]const u8;
extern "c" fn secret_value_unref(value: *anyopaque) void;
extern "c" fn g_hash_table_new_full(
    hash_func: GHashFunc,
    key_equal_func: GEqualFunc,
    key_destroy_func: ?GDestroyNotify,
    value_destroy_func: ?GDestroyNotify,
) *GHashTable;
extern "c" fn g_str_equal(v1: *const anyopaque, v2: *const anyopaque) c_int;
extern "c" fn g_str_hash(v: *const anyopaque) c_uint;
extern "c" fn g_hash_table_insert(hash_table: *GHashTable, key: *anyopaque, value: *anyopaque) c_int;
extern "c" fn g_hash_table_unref(hash_table: *GHashTable) void;
extern "c" fn g_hash_table_lookup(hash_table: *GHashTable, key: *const anyopaque) ?*anyopaque;
extern "c" fn g_strndup(str: [*]const u8, n: usize) [*:0]u8;
extern "c" fn g_free(mem: *anyopaque) void;
extern "c" fn g_error_new_literal(domain: GQuark, code: c_int, message: [*:0]const u8) *GError;
extern "c" fn g_quark_from_static_string(string: [*:0]const u8) GQuark;

const SecretService = struct {
    fn read(_: @This(), table: *GHashTable, err: *?*GError) ?*SecretValue {
        return secret_password_lookupv_binary_sync(
            &schema,
            table,
            null,
            err,
        );
    }

    fn store(
        _: @This(),
        secret_value: *SecretValue,
        table: *GHashTable,
        err: *?*GError,
    ) c_int {
        return secret_password_storev_binary_sync(
            &schema,
            table,
            null,
            "Keylace".ptr,
            secret_value,
            null,
            err,
        );
    }

    fn clear(_: @This(), table: *GHashTable, err: *?*GError) c_int {
        return secret_password_clearv_sync(
            &schema,
            table,
            null,
            err,
        );
    }
};

fn makeAttributes() [32]SecretSchemaAttribute {
    const namespace: SecretSchemaAttribute = .{ .name = "namespace", .type = .string };
    const key: SecretSchemaAttribute = .{ .name = "key", .type = .string };
    const other: SecretSchemaAttribute = .{ .name = null, .type = .string };
    return [2]SecretSchemaAttribute{ namespace, key } ++ ([_]SecretSchemaAttribute{other} ** 30);
}

fn makeAttributesTable(namespace: []const u8, key: []const u8) *GHashTable {
    const c_namespace = g_strndup(namespace.ptr, namespace.len);
    const c_key = g_strndup(key.ptr, key.len);
    const hash_table = g_hash_table_new_full(
        &g_str_hash,
        &g_str_equal,
        null,
        &g_free,
    );
    _ = g_hash_table_insert(hash_table, @constCast("namespace"), c_namespace);
    _ = g_hash_table_insert(hash_table, @constCast("key"), c_key);
    return hash_table;
}

const schema: SecretSchema = .{
    .name = "org.keylace.Secret.v1",
    .flags = .none,
    .attributes = makeAttributes(),
};

pub fn read(namespace: []const u8, key: []const u8) errors.LookupError!Secret {
    return readWith(SecretService{}, namespace, key);
}

fn readWith(api: anytype, namespace: []const u8, key: []const u8) errors.LookupError!Secret {
    const table = makeAttributesTable(namespace, key);
    defer g_hash_table_unref(table);
    var err: ?*GError = null;
    const value = api.read(table, &err);
    if (err) |unwrapped| {
        g_error_free(unwrapped);
        return errors.BackendError.BackendFailure;
    }
    const secret_value = value orelse return errors.LookupError.NotFound;
    var size: usize = 0;
    const result = secret_value_get(secret_value, &size);
    return Secret{
        .data = result[0..size],
        .origin = secret_value,
        .release = &release,
    };
}

pub fn write(namespace: []const u8, key: []const u8, value: []const u8) errors.BackendError!void {
    return writeWith(SecretService{}, namespace, key, value);
}

fn writeWith(api: anytype, namespace: []const u8, key: []const u8, value: []const u8) errors.BackendError!void {
    const size = std.math.cast(isize, value.len) orelse return errors.BackendError.SizeTooBig;
    const table = makeAttributesTable(namespace, key);
    defer g_hash_table_unref(table);
    const secret_value = secret_value_new(value.ptr, size, "application/octet-stream");
    defer secret_value_unref(secret_value);
    var err: ?*GError = null;
    const res = api.store(secret_value, table, &err);
    if (err) |unwrapped| {
        g_error_free(unwrapped);
        return errors.BackendError.BackendFailure;
    }
    if (res == 0) {
        return errors.BackendError.BackendFailure;
    }
}

pub fn remove(namespace: []const u8, key: []const u8) errors.LookupError!void {
    return removeWith(SecretService{}, namespace, key);
}

fn removeWith(api: anytype, namespace: []const u8, key: []const u8) errors.LookupError!void {
    const table = makeAttributesTable(namespace, key);
    defer g_hash_table_unref(table);
    var err: ?*GError = null;
    const res = api.clear(table, &err);
    if (err) |unwrapped| {
        g_error_free(unwrapped);
        return errors.BackendError.BackendFailure;
    }
    if (res == 0) {
        // TODO: think about locked records (libsecret will return 0 if record exists, but locked)
        // maybe take a look for secret_service_search_sync, secret_item_get_loked and secret_item_delete_sync)
        return errors.LookupError.NotFound;
    }
}

fn release(p: *const anyopaque) void {
    secret_value_unref(@constCast(p));
}

fn attributeMatches(table: *GHashTable, name: [*:0]const u8, expected: []const u8) bool {
    comptime {
        if (!builtin.is_test) {
            @compileError("attributeMatches is test-only and cannot be used in production code");
        }
    }
    const ptr = g_hash_table_lookup(table, name) orelse return false;
    const actual: [*:0]const u8 = @ptrCast(ptr);
    return std.mem.eql(u8, expected, std.mem.span(actual));
}

test "read returns NotFound for a missing item" {
    const MockSecretService = struct {
        fn read(_: @This(), _: *GHashTable, _: *?*GError) ?*SecretValue {
            return null;
        }
    };

    try std.testing.expectError(
        error.NotFound,
        readWith(
            MockSecretService{},
            "com.example.keylace.test",
            "missing",
        ),
    );
}

test "read returns BackendFailure on service error" {
    const MockSecretService = struct {
        fn read(_: @This(), _: *GHashTable, err: *?*GError) ?*SecretValue {
            const quark = g_quark_from_static_string("keylace-test-error");
            err.* = g_error_new_literal(quark, 1, "service unavailable");
            return null;
        }
    };

    try std.testing.expectError(
        error.BackendFailure,
        readWith(
            MockSecretService{},
            "com.example.keylace.test",
            "missing",
        ),
    );
}

test "read returns the bytes from the matching item" {
    const MockSecretService = struct {
        const payload = [_]u8{ 0x41, 0x00, 0xFF, 0x42 };

        fn read(_: @This(), _: *GHashTable, _: *?*GError) ?*SecretValue {
            const secret_value = secret_value_new(
                &payload,
                payload.len,
                "application/octet-stream",
            );
            return secret_value;
        }
    };

    var res = try readWith(
        MockSecretService{},
        "com.example.keylace.test",
        "existing",
    );
    defer res.deinit();
    try std.testing.expectEqualSlices(u8, &MockSecretService.payload, res.bytes());
}

test "read returns the empty string (zero bytes) from the empty matching item" {
    const MockSecretService = struct {
        const payload = [_]u8{};

        fn read(_: @This(), _: *GHashTable, _: *?*GError) ?*SecretValue {
            const secret_value = secret_value_new(
                &payload,
                payload.len,
                "application/octet-stream",
            );
            return secret_value;
        }
    };

    var res = try readWith(
        MockSecretService{},
        "com.example.keylace.test",
        "existing",
    );
    defer res.deinit();
    try std.testing.expectEqualSlices(u8, &MockSecretService.payload, res.bytes());
}

test "write stores the provided secret bytes" {
    const MockSecretService = struct {
        const payload = [_]u8{ 0x41, 0x00, 0xFF, 0x42 };
        const namespace = "com.example.keylace.test";
        const key = "some-key";

        store_calls: usize = 0,
        bytes_match: bool = false,
        attributes_valid: bool = false,

        fn store(self: *@This(), value: *SecretValue, table: *GHashTable, _: *?*GError) c_int {
            var length: usize = 0;
            const bytes = secret_value_get(value, &length);
            self.bytes_match = std.mem.eql(u8, bytes[0..length], &payload);
            self.store_calls += 1;
            self.attributes_valid = attributeMatches(table, "namespace", namespace) and
                attributeMatches(table, "key", key);
            return 1;
        }
    };

    var mock = MockSecretService{};

    try writeWith(
        &mock,
        MockSecretService.namespace,
        MockSecretService.key,
        &MockSecretService.payload,
    );
    try std.testing.expectEqual(1, mock.store_calls);
    try std.testing.expect(mock.bytes_match);
    try std.testing.expect(mock.attributes_valid);
}

test "write returns backend error when store fails" {
    const MockSecretService = struct {
        const payload = [_]u8{ 0x41, 0x00, 0xFF, 0x42 };
        const namespace = "com.example.keylace.test";
        const key = "some-key";

        fn store(_: @This(), _: *SecretValue, _: *GHashTable, err: *?*GError) c_int {
            const quark = g_quark_from_static_string("keylace-test-error");
            err.* = g_error_new_literal(quark, 1, "service unavailable");
            return 0;
        }
    };
    try std.testing.expectError(
        error.BackendFailure,
        writeWith(
            MockSecretService{},
            MockSecretService.namespace,
            MockSecretService.key,
            &MockSecretService.payload,
        ),
    );
}

test "write returns backend error when store fails and no GError" {
    const MockSecretService = struct {
        const payload = [_]u8{ 0x41, 0x00, 0xFF, 0x42 };
        const namespace = "com.example.keylace.test";
        const key = "some-key";

        fn store(_: @This(), _: *SecretValue, _: *GHashTable, _: *?*GError) c_int {
            return 0;
        }
    };
    try std.testing.expectError(
        error.BackendFailure,
        writeWith(
            MockSecretService{},
            MockSecretService.namespace,
            MockSecretService.key,
            &MockSecretService.payload,
        ),
    );
}

test "remove deletes the item matching the namespace and key" {
    const MockSecretService = struct {
        const namespace = "com.example.keylace.test";
        const key = "some-key";

        clear_calls: usize = 0,
        attributes_valid: bool = false,

        fn clear(self: *@This(), table: *GHashTable, _: *?*GError) c_int {
            self.clear_calls += 1;
            self.attributes_valid = attributeMatches(table, "namespace", namespace) and
                attributeMatches(table, "key", key);
            return 1;
        }
    };

    var mock = MockSecretService{};

    try removeWith(
        &mock,
        MockSecretService.namespace,
        MockSecretService.key,
    );
    try std.testing.expectEqual(1, mock.clear_calls);
    try std.testing.expect(mock.attributes_valid);
}

test "remove returns backend error when clear fails" {
    const MockSecretService = struct {
        const namespace = "com.example.keylace.test";
        const key = "some-key";

        fn clear(_: @This(), _: *GHashTable, err: *?*GError) c_int {
            const quark = g_quark_from_static_string("keylace-test-error");
            err.* = g_error_new_literal(quark, 1, "service unavailable");
            return 0;
        }
    };
    try std.testing.expectError(
        error.BackendFailure,
        removeWith(
            MockSecretService{},
            MockSecretService.namespace,
            MockSecretService.key,
        ),
    );
}

test "remove returns NotFound for a missing item" {
    const MockSecretService = struct {
        fn clear(_: @This(), _: *GHashTable, _: *?*GError) c_int {
            return 0;
        }
    };

    try std.testing.expectError(
        error.NotFound,
        removeWith(
            MockSecretService{},
            "com.example.keylace.test",
            "missing",
        ),
    );
}
