const secret_mod = @import("secret.zig");
const store_mod = @import("store.zig");

pub const Store = store_mod.Store;

test {
    _ = store_mod;
    _ = secret_mod;
}
