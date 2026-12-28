const std = @import("std");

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
const GHashFunc = *const fn (*const anyopaque) callconv(.c) c_uint;
const GEqualFunc = *const fn (*const anyopaque, *const anyopaque) callconv(.c) c_int;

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
extern "c" fn g_hash_table_new(hash_func: GHashFunc, key_equal_func: GEqualFunc) *GHashTable;
extern "c" fn g_str_equal(v1: *const anyopaque, v2: *const anyopaque) c_int;
extern "c" fn g_str_hash(v: *const anyopaque) c_uint;
extern "c" fn g_hash_table_insert(hash_table: *GHashTable, key: *anyopaque, value: *anyopaque) c_int;
extern "c" fn g_hash_table_unref(hash_table: *GHashTable) void;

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
