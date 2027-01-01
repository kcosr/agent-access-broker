use std::fmt;

use tokio_postgres::error::{Severity, SqlState};

/// Outcome of the outer database operation. A business refusal may instead
/// be a successful transaction whose result denies the requested action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Unavailable,
    NotApplied,
    Refused,
    Unknown,
    Replaced,
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Fault {
    Configuration,
    CredentialFile,
    Certificate,
    Login,
    Primary,
    Pool,
    Connect,
    ConnectionLimit,
    ProbeDial,
    Transport,
    Deadline,
    Statement,
    Sealed,
    Authority,
}

/// Never retain the driver error or attach it as a source. Its nested server
/// message, constraint detail, file paths or parameters may contain secrets.
#[derive(Clone, PartialEq, Eq)]
pub struct DriverError {
    outcome: Outcome,
    fault: Fault,
    code: Option<SqlState>,
}

impl fmt::Debug for DriverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Even a server-defined SQLSTATE should not be copied into logs.
        f.debug_struct("DriverError")
            .field("outcome", &self.outcome)
            .field("fault", &self.fault)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for DriverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PostgreSQL {:?} ({:?})", self.outcome, self.fault)
    }
}

impl std::error::Error for DriverError {}

impl DriverError {
    #[cfg(test)]
    pub(super) fn fault_for_test(&self) -> Fault {
        self.fault
    }

    pub fn outcome(&self) -> Outcome {
        self.outcome
    }

    /// A new physical connection was refused because PostgreSQL reported
    /// its connection limit. Existing sessions may still be usable. The
    /// same SQLSTATE on an established session never qualifies.
    pub fn is_connection_limit(&self) -> bool {
        self.fault == Fault::ConnectionLimit
    }

    /// A fresh probe failed specifically while opening the TCP socket.
    /// This never includes DNS, TLS negotiation, login or the admission query.
    pub fn is_probe_dial_failure(&self) -> bool {
        self.fault == Fault::ProbeDial
    }

    /// A disrupted connection, lock wait or temporary loss of the writable
    /// primary can qualify for another same-term renewal. This never
    /// establishes an earlier outcome or permits replay of a business write.
    /// A fresh probe timing out is inconclusive. A rejected login, an
    /// incompatible TLS configuration or a protocol violation is not.
    pub fn is_transient_contact_failure(&self) -> bool {
        self.fault == Fault::Primary
            || (self.outcome == Outcome::NotApplied
                && self.code() == Some(&SqlState::LOCK_NOT_AVAILABLE))
            || (self.transient_connection_failure()
                && matches!(
                    self.code().map(SqlState::code),
                    None | Some(
                        "08000"
                            | "08001"
                            | "08003"
                            | "08006"
                            | "53300"
                            | "57P01"
                            | "57P02"
                            | "57P03"
                            | "57P05"
                    )
                ))
    }

    pub(crate) fn transient_connection_failure(&self) -> bool {
        matches!(
            self.fault,
            Fault::Connect
                | Fault::ConnectionLimit
                | Fault::ProbeDial
                | Fault::Pool
                | Fault::Transport
                | Fault::Deadline
        )
    }

    pub(crate) fn code(&self) -> Option<&SqlState> {
        self.code.as_ref()
    }

    pub(crate) fn replaced() -> Self {
        Self::new(Outcome::Replaced, Fault::Authority)
    }

    /// A lost COMMIT reply on a read-only transaction loses the result,
    /// but cannot leave a durable mutation in doubt. Retain the original
    /// fault and SQLSTATE for connection invalidation and diagnostics.
    pub(super) fn read_only_commit(mut self) -> Self {
        if self.outcome == Outcome::Unknown {
            self.outcome = Outcome::Unavailable;
        }
        self
    }

    pub(crate) fn not_applied() -> Self {
        Self::new(Outcome::NotApplied, Fault::Sealed)
    }

    pub(crate) fn failed() -> Self {
        Self::new(Outcome::Failed, Fault::Statement)
    }

    pub(crate) fn unavailable() -> Self {
        Self::new(Outcome::Unavailable, Fault::Pool)
    }

    pub(super) fn new(outcome: Outcome, fault: Fault) -> Self {
        Self {
            outcome,
            fault,
            code: None,
        }
    }

    pub(super) fn deadline(committing: bool) -> Self {
        Self::new(
            if committing {
                Outcome::Unknown
            } else {
                Outcome::NotApplied
            },
            Fault::Deadline,
        )
    }

    pub(super) fn startup(error: tokio_postgres::Error) -> Self {
        let mut failure = Self::connect(error);
        if failure.fault == Fault::Connect
            && failure.code() == Some(&SqlState::TOO_MANY_CONNECTIONS)
        {
            failure.fault = Fault::ConnectionLimit;
        }
        failure
    }

    pub(super) fn connect(error: tokio_postgres::Error) -> Self {
        let code = error.code().cloned();
        let fault = match code.as_ref().map(SqlState::code) {
            Some(s) if s.starts_with("28") => Fault::Login,
            Some("25006") => Fault::Primary,
            Some("3D000" | "42501") => Fault::Configuration,
            _ if tls_failure(&error) => Fault::Certificate,
            // A missing password or unsupported authentication method
            // can fail locally without any server SQLSTATE. Keep such
            // failures out of the control lane's transient retry.
            None if !error.is_closed() && !is_io(&error) => Fault::Configuration,
            // A rejected or interrupted new connection is not evidence
            // of a fault on already authenticated data or control sockets.
            _ => Fault::Connect,
        };
        Self {
            outcome: Outcome::Unavailable,
            fault,
            code,
        }
    }

    pub(super) fn sql(error: tokio_postgres::Error, committing: bool) -> Self {
        let code = error.code().cloned();
        let uncertain = if committing {
            Outcome::Unknown
        } else {
            Outcome::NotApplied
        };
        let fatal = error.as_db_error().is_some_and(|db| {
            matches!(
                db.parsed_severity(),
                Some(Severity::Fatal | Severity::Panic)
            )
        });
        let (outcome, fault) = match code.as_ref().map(SqlState::code) {
            state
                if state.is_some_and(|s| s.starts_with("53") || s.starts_with("58"))
                    || tls_failure(&error)
                    || error.is_closed()
                    || is_io(&error) =>
            {
                // Resource exhaustion, server system faults and a broken TLS
                // channel cannot establish a COMMIT outcome. The pump can
                // observe the TLS error while the client sees only closure.
                let outcome = if committing {
                    Outcome::Unknown
                } else {
                    Outcome::Unavailable
                };
                (outcome, Fault::Transport)
            }
            None if !committing => (Outcome::Failed, Fault::Statement),
            None => (uncertain, Fault::Transport),
            Some(s)
                if fatal
                    || s.starts_with("08")
                    || matches!(s, "40003" | "57P01" | "57P02" | "57P03" | "57P04" | "57P05") =>
            {
                (uncertain, Fault::Transport)
            }
            Some("25006") => (Outcome::NotApplied, Fault::Primary),
            Some(s) if s.starts_with("23") => (Outcome::Refused, Fault::Statement),
            Some("55P03" | "57014" | "40001" | "40P01" | "25P02" | "25P01") => {
                (Outcome::NotApplied, Fault::Statement)
            }
            Some(_) => (Outcome::Failed, Fault::Statement),
        };
        Self {
            outcome,
            fault,
            code,
        }
    }

    pub(super) fn invalidates_pool(&self) -> bool {
        matches!(
            self.fault,
            Fault::Transport | Fault::Deadline | Fault::Primary
        )
    }
}

fn is_io(error: &tokio_postgres::Error) -> bool {
    use std::error::Error;
    error.source().is_some_and(|e| e.is::<std::io::Error>())
}

fn tls_failure(error: &tokio_postgres::Error) -> bool {
    use std::error::Error;
    let mut next = error.source();
    while let Some(cause) = next {
        if cause.is::<rustls::Error>()
            || cause
                .downcast_ref::<std::io::Error>()
                .and_then(std::io::Error::get_ref)
                .is_some_and(|inner| inner.is::<rustls::Error>())
        {
            return true;
        }
        next = cause.source();
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renewal_and_probe_retries_exclude_configuration_and_authentication_errors() {
        for fault in [
            Fault::Configuration,
            Fault::Certificate,
            Fault::Login,
            Fault::CredentialFile,
            Fault::Statement,
            Fault::Authority,
        ] {
            let failure = DriverError::new(Outcome::Unavailable, fault);
            assert!(!failure.is_transient_contact_failure(), "{fault:?}");
        }
        for fault in [
            Fault::Primary,
            Fault::ProbeDial,
            Fault::Deadline,
            Fault::ConnectionLimit,
        ] {
            let failure = DriverError::new(Outcome::Unavailable, fault);
            assert!(failure.is_transient_contact_failure(), "{fault:?}");
        }
        let mut interrupted = DriverError::new(Outcome::Unavailable, Fault::Connect);
        assert!(interrupted.is_transient_contact_failure());
        interrupted.code = Some(SqlState::PROTOCOL_VIOLATION);
        assert!(!interrupted.is_transient_contact_failure());
        interrupted.code = Some(SqlState::CANNOT_CONNECT_NOW);
        assert!(interrupted.is_transient_contact_failure());
    }
}
