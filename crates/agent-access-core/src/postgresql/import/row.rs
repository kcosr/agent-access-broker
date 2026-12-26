//! Logical values have one representation on both sides of the offline copy.
//! Text is checked before conversion. Preserve JSON, times, ciphertext and
//! optional values byte-for-byte. Never use Debug or Display on row data.

use rusqlite::types::ValueRef;
use sha2::{Digest, Sha256};
use tokio_postgres::{
    Row,
    types::{ToSql, Type},
};

use super::{ImportError, IssueKind, Result, TableFingerprint};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Kind {
    Text,
    Integer,
    Blob,
}

impl Kind {
    fn label(self) -> &'static [u8] {
        match self {
            Self::Text => b"TEXT",
            Self::Integer => b"INTEGER",
            Self::Blob => b"BLOB",
        }
    }
}

pub(super) struct Column {
    pub name: String,
    pub kind: Kind,
    pub required: bool,
}

pub(super) struct Table {
    pub name: String,
    pub columns: Vec<Column>,
    pub key: Vec<usize>,
}

impl Table {
    pub fn fields(&self) -> String {
        self.columns
            .iter()
            .map(|col| col.name.as_str())
            .collect::<Vec<_>>()
            .join(",")
    }

    pub fn order(&self) -> String {
        self.key
            .iter()
            .map(|&idx| self.columns[idx].name.as_str())
            .collect::<Vec<_>>()
            .join(",")
    }
}

pub(super) type Bind<'a> = (&'a (dyn ToSql + Sync), Type);

pub(super) enum Cell {
    Text(String),
    Integer(i64),
    Blob(Vec<u8>),
    Null(Kind),
}

impl Cell {
    pub fn from_source(
        value: ValueRef<'_>,
        column: &Column,
    ) -> std::result::Result<Self, IssueKind> {
        match value {
            ValueRef::Null if column.required => Err(IssueKind::Null),
            ValueRef::Null => Ok(Self::Null(column.kind)),
            ValueRef::Text(bytes) if column.kind == Kind::Text => {
                if bytes.contains(&0) {
                    return Err(IssueKind::Nul);
                }
                let text = std::str::from_utf8(bytes).map_err(|_| IssueKind::Utf8)?;
                // IgnoredAny skips numeric range and UTF-16 escape checks.
                // Validate a single value, then copy the original text.
                if column.name.ends_with("_json")
                    && serde_json::from_str::<serde_json::Value>(text).is_err()
                {
                    return Err(IssueKind::Json);
                }
                Ok(Self::Text(text.to_owned()))
            }
            ValueRef::Integer(value) if column.kind == Kind::Integer => Ok(Self::Integer(value)),
            ValueRef::Blob(bytes) if column.kind == Kind::Blob => Ok(Self::Blob(bytes.to_vec())),
            _ => Err(IssueKind::Storage),
        }
    }

    pub fn from_target(row: &Row, index: usize, kind: Kind) -> Result<Self> {
        let invalid = |_| ImportError::Target;
        let null = Self::Null(kind);
        Ok(match kind {
            Kind::Text => row
                .try_get::<_, Option<String>>(index)
                .map_err(invalid)?
                .map_or(null, Self::Text),
            Kind::Integer => row
                .try_get::<_, Option<i64>>(index)
                .map_err(invalid)?
                .map_or(null, Self::Integer),
            Kind::Blob => row
                .try_get::<_, Option<Vec<u8>>>(index)
                .map_err(invalid)?
                .map_or(null, Self::Blob),
        })
    }

    pub fn bind(&self) -> Bind<'_> {
        match self {
            Self::Text(s) => (s, Type::TEXT),
            Self::Integer(i) => (i, Type::INT8),
            Self::Blob(b) => (b, Type::BYTEA),
            Self::Null(Kind::Text) => (&None::<String>, Type::TEXT),
            Self::Null(Kind::Integer) => (&None::<i64>, Type::INT8),
            Self::Null(Kind::Blob) => (&None::<Vec<u8>>, Type::BYTEA),
        }
    }

    pub fn size(&self) -> usize {
        4 + match self {
            Self::Text(s) => s.len(),
            Self::Integer(_) => 8,
            Self::Blob(b) => b.len(),
            Self::Null(_) => 0,
        }
    }
}

pub(super) struct Fingerprint {
    count: u64,
    hash: Sha256,
}

fn frame(hash: &mut Sha256, bytes: &[u8]) {
    hash.update((bytes.len() as u64).to_be_bytes());
    hash.update(bytes);
}

impl Fingerprint {
    pub fn new(table: &Table) -> Self {
        let mut hash = Sha256::new();
        hash.update(b"aab-offline-v1\0");
        frame(&mut hash, table.name.as_bytes());
        hash.update((table.columns.len() as u64).to_be_bytes());
        for column in &table.columns {
            frame(&mut hash, column.name.as_bytes());
            frame(&mut hash, column.kind.label());
        }
        Self { count: 0, hash }
    }

    pub fn row(&mut self, values: &[Cell]) {
        self.count += 1;
        self.hash.update(b"R");
        for value in values {
            self.hash
                .update([u8::from(!matches!(value, Cell::Null(_)))]);
            match value {
                Cell::Text(s) => frame(&mut self.hash, s.as_bytes()),
                Cell::Integer(i) => frame(&mut self.hash, &i.to_be_bytes()),
                Cell::Blob(b) => frame(&mut self.hash, b),
                Cell::Null(_) => (),
            }
        }
    }

    pub fn finish(mut self, table: &Table) -> TableFingerprint {
        self.hash.update(b"E");
        self.hash.update(self.count.to_be_bytes());
        TableFingerprint {
            table: table.name.clone(),
            rows: self.count,
            sha256: format!("{:x}", self.hash.finalize()),
        }
    }
}
