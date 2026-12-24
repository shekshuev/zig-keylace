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

const MacOSError = error{
    ReadError,
    SizeTooBig,
    NotImplemented,
    NotFound,
};

extern "Security" const kSecClass: *const CFString;
extern "Security" const kSecClassGenericPassword: *const CFString;
extern "Security" const kSecAttrService: *const CFString;
extern "Security" const kSecAttrAccount: *const CFString;
extern "Security" const kSecReturnData: *const CFString;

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
extern "Security" fn SecItemCopyMatching(
    query: *const CFDictionary,
    result: ?*CFTypeRef,
) OSStatus;
extern "CoreFoundation" fn CFRelease(value: *const anyopaque) void;
extern "CoreFoundation" fn CFDataGetLength(data: *const CFData) c_long;
extern "CoreFoundation" fn CFDataGetBytePtr(data: *const CFData) ?[*]const u8;

pub fn read(namespace: []const u8, key: []const u8) MacOSError!Secret {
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
    const status = SecItemCopyMatching(query, &result);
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
