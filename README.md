# keylace

Minimal Zig library for storing secrets in the OS keychain/keyring. No allocator required. 

> Hand-typed by a mammal with a keyboard. Zero AI. If something breaks, blame the human.

## Platform status

- **macOS**: uses `Security` and `CoreFoundation` 
- **Linux**: uses `libsecret-1` and links `libc`
- **Windows**: in development, all operations return `error.BackendFailure`.
- **Other OSes**: not supported yet (compile error).

On Linux, `libsecret-1` development files must be installed so Zig can link it.

## Install

Requires Zig 0.16.

Fetch the repository with `zig fetch --save=keylace git+https://github.com/shekshuev/zig-keylace.git`, then wire up the module in `build.zig`:

```zig
const keylace = b.dependency("keylace", .{
    .target = target,
});
exe.root_module.addImport("keylace", keylace.module("keylace"));
```

## Usage

```zig
const keylace = @import("keylace");

pub fn main() !void {
    var store = try keylace.Store.init("com.example.app");

    try store.write("api_token", "1234567890");

    // Owned by the OS backend and must be released
    var secret = try store.read("api_token");
    defer secret.deinit();
    const bytes = secret.bytes();
    _ = bytes;

    // Or copy straight into your own buffer and let readInto release the backend handle.
    var buf: [256]u8 = undefined;
    switch (try store.readInto("api_token", &buf)) {
        .written => |n| {
            const token = buf[0..n];
            _ = token;
        },
        .buffer_too_small => |needed| {
            // buf is left untouched; secret is already released; needed contains required buffer size
            _ = needed;
        },
    }

    try store.remove("api_token");
}
```

## Notes & caveats

- `Store` borrows `namespace` without copying, so keep the slice alive while using it.
- `namespace` and `key` must be non-empty, valid UTF-8, and contain no `\x00` bytes (`error.InvalidIdentifier` cause linux backend works with C-strings).
- Values are arbitrary binary slices (`[]const u8`), including empty slices and null bytes.
- Writing to an existing key overwrites it.

## Errors

Exported error sets:

- `InitError`: `InvalidIdentifier`
- `WriteError`: `InvalidIdentifier`, `BackendFailure`, `SizeTooBig`
- `ReadError`: `InvalidIdentifier`, `NotFound`, `BackendFailure`, `SizeTooBig`
- `RemoveError`: `InvalidIdentifier`, `NotFound`, `BackendFailure`, `SizeTooBig`

## Tests

```sh
zig build test --summary all
```

## License

[MIT](LICENSE)
