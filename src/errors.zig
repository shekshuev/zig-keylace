pub const InitError = error{InvalidIdentifier};

pub const BackendError = error{ BackendFailure, SizeTooBig };
pub const LookupError = BackendError || error{NotFound};

pub const ReadError = InitError || LookupError;
pub const WriteError = InitError || BackendError;
pub const RemoveError = InitError || LookupError;
