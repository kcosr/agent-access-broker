//! PostgreSQL storage for managed access. Audit storage remains independent.

pub mod config;

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
