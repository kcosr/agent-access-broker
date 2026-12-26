//! Transaction control is private. Hand-written commands run through the
//! extended protocol, which also rejects multiple commands in one Parse.
use super::Class;

pub(super) fn begin(class: Class) -> String {
    let isolation = match class {
        Class::Snapshot | Class::Integrity | Class::Export | Class::Preload => "REPEATABLE READ",
        _ => "READ COMMITTED",
    };
    let access = if class.read_only() {
        "READ ONLY"
    } else {
        "READ WRITE"
    };
    let (statement, idle) = match class {
        Class::Offline => (60, 60),
        Class::Integrity => (60, 30),
        Class::Export | Class::Preload => (30, 15),
        _ => (5, 2),
    };
    let guard = match class {
        Class::Control | Class::Exclusive | Class::Offline => {
            "SELECT pg_catalog.pg_advisory_xact_lock(1094795856, 1)"
        }
        Class::Usage | Class::Renewal => {
            "SELECT pg_catalog.pg_advisory_xact_lock_shared(1094795856, 1)"
        }
        Class::Read
        | Class::ControlRead
        | Class::Snapshot
        | Class::Integrity
        | Class::Export
        | Class::Preload
        | Class::Auxiliary
        | Class::Offer => "",
    };
    format!(
        "BEGIN ISOLATION LEVEL {isolation} {access};
        SET LOCAL search_path=pg_catalog,main,pg_temp;
        SET LOCAL standard_conforming_strings='on';
        SET LOCAL lock_timeout='1s';
        SET LOCAL statement_timeout='{statement}s';
        SET LOCAL idle_in_transaction_session_timeout='{idle}s';
        {guard}"
    )
}

// This is a guard against accidentally issuing transaction control from
// application code, not an interface for user-provided SQL. Only recognize
// command prefixes we issue. Bind every application value as a parameter.
pub(super) fn permitted(sql: &str) -> bool {
    let Some(sql) = skip_trivia(sql) else {
        return false;
    };
    let mut words = sql
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|w| !w.is_empty());
    let Some(cmd) = words.next() else {
        return false;
    };
    if cmd.eq_ignore_ascii_case("SET") {
        return words
            .next()
            .is_some_and(|w| w.eq_ignore_ascii_case("LOCAL"))
            && words.next().is_some_and(|w| {
                [
                    "search_path",
                    "statement_timeout",
                    "idle_in_transaction_session_timeout",
                    "lock_timeout",
                ]
                .iter()
                .any(|option| w.eq_ignore_ascii_case(option))
            });
    }
    [
        "SELECT", "WITH", "VALUES", "INSERT", "UPDATE", "DELETE", "CREATE", "ALTER", "DROP",
        "COMMENT", "GRANT", "REVOKE", "LOCK", "TRUNCATE", "SHOW", "ANALYZE",
    ]
    .iter()
    .any(|word| cmd.eq_ignore_ascii_case(word))
}

fn skip_trivia(mut sql: &str) -> Option<&str> {
    loop {
        sql = sql.trim_start();
        if let Some(rest) = sql.strip_prefix("--") {
            sql = rest.trim_start_matches(|c| c != '\n' && c != '\r');
        } else if let Some(rest) = sql.strip_prefix("/*") {
            sql = after_comment(rest)?;
        } else {
            return Some(sql);
        }
    }
}

fn after_comment(mut input: &str) -> Option<&str> {
    let mut nested = 1;
    loop {
        let end = input.find("*/")?;
        if let Some(start) = input[..end].find("/*") {
            nested += 1;
            input = &input[start + 2..];
        } else {
            nested -= 1;
            input = &input[end + 2..];
            if nested == 0 {
                return Some(input);
            }
        }
    }
}

/// Split the repository's DDL, preserving semicolons in quoted values,
/// identifiers, comments and dollar-quoted PL/pgSQL bodies. Each returned
/// statement is checked independently and sent in a separate unnamed Parse.
pub(super) fn batch(mut sql: &str) -> Option<Vec<&str>> {
    let mut statements = Vec::new();
    loop {
        sql = skip_trivia(sql)?;
        if sql.is_empty() {
            return Some(statements);
        }
        let mut tail = sql;
        while !tail.is_empty() {
            let Some(offset) = tail.find([';', '\'', '"', '$', '-', '/']) else {
                tail = "";
                break;
            };
            tail = &tail[offset..];
            match tail.as_bytes()[0] {
                b';' => break,
                b'\'' | b'"' => {
                    let quote = tail.as_bytes()[0] as char;
                    tail = &tail[1..];
                    loop {
                        tail = &tail[tail.find(quote)? + 1..];
                        if !tail.starts_with(quote) {
                            break;
                        }
                        tail = &tail[1..];
                    }
                }
                b'$' => {
                    let end = tail[1..].find('$')? + 1;
                    if !tail[1..end]
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    {
                        return None;
                    }
                    let tag = &tail[..=end];
                    tail = &tail[end + 1..];
                    tail = &tail[tail.find(tag)? + tag.len()..];
                }
                b'/' if tail.starts_with("/*") => tail = after_comment(&tail[2..])?,
                b'-' if tail.starts_with("--") => {
                    tail = tail.trim_start_matches(|c| c != '\n' && c != '\r')
                }
                _ => tail = &tail[1..],
            }
        }
        let statement = sql[..sql.len() - tail.len()].trim();
        if !statement.is_empty() {
            if !permitted(statement) {
                return None;
            }
            statements.push(statement);
        }
        sql = tail.strip_prefix(';').unwrap_or(tail);
    }
}
