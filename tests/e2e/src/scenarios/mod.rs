pub mod adversarial;
pub mod api;
pub mod basic;
pub mod contracts;
pub mod native;
pub mod network;
pub mod tx;

/// `?` for functions returning Outcome.
#[macro_export]
macro_rules! tri {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(e) => return $crate::report::Outcome::Fail(format!("{}", e)),
        }
    };
}

/// Fail unless `cond`.
#[macro_export]
macro_rules! ensure {
    ($cond:expr, $($fmt:tt)*) => {
        if !$cond {
            return $crate::report::Outcome::Fail(format!($($fmt)*));
        }
    };
}
