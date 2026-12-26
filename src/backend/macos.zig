const std = @import("std");

const Secret = @import("../secret.zig").Secret;

const CFIndex = isize;
const CFTypeID = usize;
const CFData = opaque {};
const CFAllocator = opaque {};
const CFStringEncoding = u32;
const CFString = opaque {};
const CFBoolean = opaque {};
const CFDictionary = opaque {};
const CFDictionaryKeyCallBacks = opaque {};
const CFDictionaryValueCallBacks = opaque {};
const CFTypeRef = ?*const anyopaque;
const OSStatus = i32;
const cf_encoding: CFStringEncoding = 0x08000100; // UTF-8
const err_sec_item_not_found: OSStatus = -25300;
const err_sec_duplicate_item: OSStatus = -25299;

const MacOSError = error{
    ReadError,
    WriteError,
    SizeTooBig,
    NotImplemented,
    NotFound,
};

extern "Security" const kSecClass: *const CFString;
extern "Security" const kSecClassGenericPassword: *const CFString;
extern "Security" const kSecAttrService: *const CFString;
extern "Security" const kSecAttrAccount: *const CFString;
extern "Security" const kSecReturnData: *const CFString;
extern "Security" const kSecValueData: *const CFString;
extern "Security" fn SecItemCopyMatching(
    query: *const CFDictionary,
    result: ?*CFTypeRef,
) OSStatus;
extern "Security" fn SecItemAdd(
    query: *const CFDictionary,
    result: ?*CFTypeRef,
) OSStatus;
extern "Security" fn SecItemUpdate(
    query: *const CFDictionary,
    attributesToUpdate: *const CFDictionary,
) OSStatus;

extern "CoreFoundation" const kCFBooleanTrue: *const CFBoolean;
extern "CoreFoundation" const kCFTypeDictionaryKeyCallBacks: CFDictionaryKeyCallBacks;
extern "CoreFoundation" const kCFTypeDictionaryValueCallBacks: CFDictionaryValueCallBacks;
extern "CoreFoundation" fn CFGetTypeID(cf: CFTypeRef) CFTypeID;
extern "CoreFoundation" fn CFDataGetTypeID() CFTypeID;
extern "CoreFoundation" fn CFStringCreateWithBytes(
    allocator: ?*const CFAllocator,
    bytes: [*]const u8,
    numBytes: CFIndex,
    encoding: CFStringEncoding,
    isExternalRepresentation: u8,
) ?*const CFString;
extern "CoreFoundation" fn CFDictionaryCreate(
    allocator: ?*const CFAllocator,
    keys: [*]*const anyopaque,
    values: [*]*const anyopaque,
    count: CFIndex,
    key_callbacks: *const CFDictionaryKeyCallBacks,
    value_callbacks: *const CFDictionaryValueCallBacks,
) ?*const CFDictionary;
extern "CoreFoundation" fn CFDictionaryGetCount(dictionary: *const CFDictionary) CFIndex;
extern "CoreFoundation" fn CFDictionaryGetValue(dictionary: *const CFDictionary, key: *const anyopaque) CFTypeRef;
extern "CoreFoundation" fn CFRelease(value: *const anyopaque) void;
extern "CoreFoundation" fn CFDataGetLength(data: *const CFData) c_long;
extern "CoreFoundation" fn CFDataGetBytePtr(data: *const CFData) ?[*]const u8;
extern "CoreFoundation" fn CFDataCreate(
    allocator: ?*const CFAllocator,
    bytes: [*]const u8,
    length: c_long,
) ?*const CFData;

pub fn read(namespace: []const u8, key: []const u8) MacOSError!Secret {
    return readWith(Keychain{}, namespace, key);
}

fn readWith(api: anytype, namespace: []const u8, key: []const u8) MacOSError!Secret {
    const cf_key = try zigBytesToCFString(key);
    defer CFRelease(cf_key);
    const cf_namespace = try zigBytesToCFString(namespace);
    defer CFRelease(cf_namespace);

    var keys = [_]*const anyopaque{
        kSecClass, kSecAttrService, kSecAttrAccount, kSecReturnData,
    };
    var values = [_]*const anyopaque{
        kSecClassGenericPassword, cf_namespace, cf_key, kCFBooleanTrue,
    };
    const query = CFDictionaryCreate(
        null,
        &keys,
        &values,
        keys.len,
        &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks,
    ) orelse return error.ReadError;
    defer CFRelease(query);

    var result: CFTypeRef = null;
    const status = api.copyMatching(query, &result);
    errdefer if (result) |item| CFRelease(item);
    switch (status) {
        err_sec_item_not_found => return error.NotFound,
        0 => {},
        else => return error.ReadError,
    }
    const item = result orelse return error.ReadError;
    if (CFGetTypeID(item) != CFDataGetTypeID()) {
        return error.ReadError;
    }
    const cf_data: *const CFData = @ptrCast(item);
    const length = std.math.cast(usize, CFDataGetLength(cf_data)) orelse return error.ReadError;
    if (length == 0) {
        return Secret.init("", item, release);
    }
    const ptr = CFDataGetBytePtr(cf_data) orelse return error.ReadError;
    return Secret.init(ptr[0..length], item, release);
}

pub fn write(namespace: []const u8, key: []const u8, value: []const u8) MacOSError!void {
    return writeWith(Keychain{}, namespace, key, value);
}

const Keychain = struct {
    fn copyMatching(_: @This(), query: *const CFDictionary, result: *CFTypeRef) OSStatus {
        return SecItemCopyMatching(query, result);
    }

    fn add(_: @This(), query: *const CFDictionary) OSStatus {
        return SecItemAdd(query, null);
    }

    fn update(_: @This(), query: *const CFDictionary, attributes: *const CFDictionary) OSStatus {
        return SecItemUpdate(query, attributes);
    }
};

fn writeWith(api: anytype, namespace: []const u8, key: []const u8, value: []const u8) MacOSError!void {
    const cf_key = try zigBytesToCFString(key);
    defer CFRelease(cf_key);
    const cf_namespace = try zigBytesToCFString(namespace);
    defer CFRelease(cf_namespace);
    const size = std.math.cast(CFIndex, value.len) orelse return error.SizeTooBig;
    const cf_data =
        CFDataCreate(
            null,
            value.ptr,
            size,
        ) orelse return error.WriteError;
    defer CFRelease(cf_data);

    var keys = [_]*const anyopaque{
        kSecClass, kSecAttrService, kSecAttrAccount, kSecValueData,
    };
    var values = [_]*const anyopaque{
        kSecClassGenericPassword, cf_namespace, cf_key, cf_data,
    };
    const query = CFDictionaryCreate(
        null,
        &keys,
        &values,
        keys.len,
        &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks,
    ) orelse return error.ReadError;
    defer CFRelease(query);

    var status = api.add(query);
    const duplicate = switch (status) {
        0 => false,
        err_sec_duplicate_item => true,
        else => return error.WriteError,
    };

    if (duplicate) {
        var query_keys = [_]*const anyopaque{
            kSecClass, kSecAttrService, kSecAttrAccount,
        };
        var query_values = [_]*const anyopaque{
            kSecClassGenericPassword, cf_namespace, cf_key,
        };
        const upd_query = CFDictionaryCreate(
            null,
            &query_keys,
            &query_values,
            query_keys.len,
            &kCFTypeDictionaryKeyCallBacks,
            &kCFTypeDictionaryValueCallBacks,
        ) orelse return error.WriteError;
        defer CFRelease(upd_query);
        var attr_keys = [_]*const anyopaque{kSecValueData};
        var attr_values = [_]*const anyopaque{cf_data};
        const attrs = CFDictionaryCreate(
            null,
            &attr_keys,
            &attr_values,
            attr_keys.len,
            &kCFTypeDictionaryKeyCallBacks,
            &kCFTypeDictionaryValueCallBacks,
        ) orelse return error.WriteError;
        defer CFRelease(attrs);

        status = api.update(upd_query, attrs);
        switch (status) {
            0 => {},
            else => return error.WriteError,
        }
    }
}

fn release(p: *const anyopaque) void {
    CFRelease(p);
}

fn zigBytesToCFString(input: []const u8) MacOSError!*const CFString {
    const size: isize = std.math.cast(CFIndex, input.len) orelse return error.SizeTooBig;
    const cf_str = CFStringCreateWithBytes(
        null,
        input.ptr,
        size,
        cf_encoding,
        0,
    ) orelse return error.ReadError;
    return cf_str;
}

test "write creates a new item without updating it" {
    const MockKeychain = struct {
        add_calls: usize = 0,
        update_calls: usize = 0,
        has_value_data: bool = false,

        fn add(self: *@This(), query: *const CFDictionary) OSStatus {
            self.add_calls += 1;
            self.has_value_data = CFDictionaryGetValue(query, kSecValueData) != null;
            return 0;
        }

        fn update(self: *@This(), _: *const CFDictionary, _: *const CFDictionary) OSStatus {
            self.update_calls += 1;
            return 0;
        }
    };

    var api: MockKeychain = .{};
    try writeWith(&api, "com.example.keylace.test", "new", &.{ 0x41, 0x00, 0xff });
    try std.testing.expectEqual(@as(usize, 1), api.add_calls);
    try std.testing.expectEqual(@as(usize, 0), api.update_calls);
    try std.testing.expect(api.has_value_data);
}

test "read returns the bytes from the matching item" {
    const MockKeychain = struct {
        const payload = [_]u8{ 0x41, 0x00, 0xff };

        read_calls: usize = 0,
        requests_data: bool = false,

        fn copyMatching(self: *@This(), query: *const CFDictionary, result: *CFTypeRef) OSStatus {
            self.read_calls += 1;
            self.requests_data = CFDictionaryGetValue(query, kSecReturnData) != null;
            result.* = CFDataCreate(null, &payload, payload.len);
            return 0;
        }
    };

    var api: MockKeychain = .{};
    var secret = try readWith(&api, "com.example.keylace.test", "existing");
    defer secret.deinit();

    try std.testing.expectEqual(@as(usize, 1), api.read_calls);
    try std.testing.expect(api.requests_data);
    try std.testing.expectEqualSlices(u8, &MockKeychain.payload, secret.bytes());
}

test "write updates an existing item with the new bytes" {
    const MockKeychain = struct {
        const payload = [_]u8{ 0x41, 0x00, 0xff };

        add_calls: usize = 0,
        update_calls: usize = 0,
        update_matches: bool = false,

        fn add(self: *@This(), _: *const CFDictionary) OSStatus {
            self.add_calls += 1;
            return err_sec_duplicate_item;
        }

        fn update(self: *@This(), query: *const CFDictionary, attributes: *const CFDictionary) OSStatus {
            self.update_calls += 1;
            self.update_matches = matchesUpdate(query, attributes);
            return 0;
        }

        fn matchesUpdate(query: *const CFDictionary, attributes: *const CFDictionary) bool {
            if (CFDictionaryGetCount(query) != 3 or CFDictionaryGetCount(attributes) != 1) return false;
            if (CFDictionaryGetValue(query, kSecClass) == null or
                CFDictionaryGetValue(query, kSecAttrService) == null or
                CFDictionaryGetValue(query, kSecAttrAccount) == null) return false;

            const item = CFDictionaryGetValue(attributes, kSecValueData) orelse return false;
            if (CFGetTypeID(item) != CFDataGetTypeID()) return false;
            const data: *const CFData = @ptrCast(item);
            if (CFDataGetLength(data) != payload.len) return false;
            const bytes = CFDataGetBytePtr(data) orelse return false;
            return std.mem.eql(u8, &payload, bytes[0..payload.len]);
        }
    };

    var api: MockKeychain = .{};
    try writeWith(&api, "com.example.keylace.test", "existing", &MockKeychain.payload);
    try std.testing.expectEqual(@as(usize, 1), api.add_calls);
    try std.testing.expectEqual(@as(usize, 1), api.update_calls);
    try std.testing.expect(api.update_matches);
}
