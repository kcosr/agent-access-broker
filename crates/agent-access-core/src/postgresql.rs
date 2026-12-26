//! PostgreSQL storage for managed access. Audit storage remains independent.

pub mod audit;
pub mod config;
pub mod deployment;
pub mod driver;
pub mod import;
pub(crate) mod late_return;
pub mod ownership;
pub mod schema;

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
