const errors = @import("errors.zig");
const secret_mod = @import("secret.zig");
const store_mod = @import("store.zig");

pub const InitError = errors.InitError;
pub const ReadError = errors.ReadError;
pub const RemoveError = errors.RemoveError;
pub const WriteError = errors.WriteError;
pub const Store = store_mod.Store;
pub const Secret = secret_mod.Secret;
pub const ReadIntoResult = store_mod.ReadIntoResult;

test {
    _ = store_mod;
    _ = secret_mod;
}
