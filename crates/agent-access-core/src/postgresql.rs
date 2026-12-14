//! PostgreSQL storage for managed access. Audit storage remains independent.

pub mod config;
pub mod driver;

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
