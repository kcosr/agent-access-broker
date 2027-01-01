//! Read the final managed SQLite format in a single held read transaction.
//! Only SQL and identifiers taken from the binary's own catalog are trusted.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
    sync::Arc,
    time::Duration,
};

use rusqlite::{Connection, OpenFlags, OptionalExtension, types::ValueRef};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use crate::{CredentialKeyRing, managed_store::sqlite_material};

use super::{
    Counters, ImportError, ImportReport, Result, SOURCE_VERSION, SourceIssues,
    row::{Cell, Column, Fingerprint, Kind, Table},
};

pub(super) const PAGE_BYTES: usize = 4 * 1024 * 1024;
pub(super) const PAGE_ROWS: usize = 128;

pub(super) struct Plan {
    pub tables: Vec<Arc<Table>>,
    pub max_row_bytes: Vec<usize>,
    pub report: ImportReport,
}

pub(super) struct Batch {
    pub table: Arc<Table>,
    pub first_row: u64,
    pub rows: Vec<Vec<Cell>>,
}

pub(super) struct Source {
    db: Connection,
    backup: Backup,
    pub plan: Arc<Plan>,
}

/// A private, stopped backup is a single file. SQLite's ordinary read-only
/// open may still create or update WAL sidecars. Instead use immutable mode
/// only after excluding journals, hold a shared file lock for both passes
/// and recheck the path and metadata on completion. The lock coordinates
/// backup tools. It does not substitute for stopping SQLite writers.
struct Backup {
    path: std::path::PathBuf,
    _lock: fs::File,
    original: fs::Metadata,
}

impl Backup {
    fn open(path: &Path) -> Result<Self> {
        let path = std::path::absolute(path).map_err(|_| ImportError::Open)?;
        private_file(&path)?;
        let mut options = fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = options.open(&path).map_err(|_| ImportError::Open)?;
        file.try_lock_shared().map_err(|_| ImportError::Unstable)?;
        let original = file.metadata().map_err(|_| ImportError::Open)?;
        let backup = Self {
            path,
            _lock: file,
            original,
        };
        backup.check()?;
        Ok(backup)
    }

    fn check(&self) -> Result<()> {
        let current = private_file(&self.path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let identity = |m: &fs::Metadata| (m.dev(), m.ino(), m.ctime(), m.ctime_nsec());
            if identity(&current) != identity(&self.original) {
                return Err(ImportError::Unstable);
            }
        }
        if current.len() != self.original.len()
            || current.modified().ok() != self.original.modified().ok()
        {
            return Err(ImportError::Unstable);
        }
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut name = self.path.as_os_str().to_os_string();
            name.push(suffix);
            match fs::symlink_metadata(name) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Ok(m) if m.is_file() => return Err(ImportError::Unstable),
                _ => return Err(ImportError::Open),
            }
        }
        Ok(())
    }

    fn connect(&self) -> Result<Connection> {
        // Percent-encode the filename first. A literal '?' or '#' in a path
        // must never supply its own URI options or redirect to another file.
        let mut uri = url::Url::from_file_path(&self.path).map_err(|_| ImportError::Open)?;
        uri.set_query(Some("immutable=1&mode=ro"));
        let db = Connection::open_with_flags(
            uri.as_str(),
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|_| ImportError::Open)?;
        db.busy_timeout(Duration::ZERO)?;
        db.execute_batch(
            "PRAGMA trusted_schema=OFF;
             PRAGMA query_only=ON;
             PRAGMA foreign_keys=ON;
             PRAGMA temp_store=MEMORY;
             BEGIN DEFERRED;",
        )?;
        Ok(db)
    }
}

fn private_file(path: &Path) -> Result<fs::Metadata> {
    let metadata = fs::symlink_metadata(path).map_err(|_| ImportError::Open)?;
    if !metadata.is_file() {
        return Err(ImportError::Open);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        crate::fs_permissions::check_sensitive_file(&metadata).map_err(|_| ImportError::Open)?;
        if !matches!(metadata.permissions().mode() & 0o7777, 0o400 | 0o600) {
            return Err(ImportError::Open);
        }
    }
    Ok(metadata)
}

fn objects(conn: &Connection) -> Result<Vec<(String, String, String, String)>> {
    let mut st = conn.prepare(
        "SELECT type,name,tbl_name,sql FROM sqlite_schema
         WHERE name NOT GLOB 'sqlite_*' ORDER BY type,name",
    )?;
    let rows = st.query_map([], |row| {
        Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

// Do not collapse "TEXT" and "TEX T" to the same declared type.
fn sql_words(sql: &str) -> impl Iterator<Item = String> + '_ {
    sql.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|word| !word.is_empty())
        .map(str::to_ascii_lowercase)
}

fn check_definitions(db: &Connection, expected: &Connection) -> Result<()> {
    use crate::sqlite_support::{SqliteStoreLabel, normalized_object_sql};
    const LABEL: SqliteStoreLabel = SqliteStoreLabel {
        name: "managed SQLite backup",
        incompatible_message: "incompatible managed SQLite backup",
    };
    let actual = objects(db)?;
    let known = objects(expected)?;
    if actual.len() != known.len() {
        return Err(ImportError::Format);
    }
    for ((kind, name, table, sql), (want_kind, want_name, want_table, want_sql)) in
        actual.into_iter().zip(known)
    {
        if kind != want_kind || name != want_name || table != want_table {
            return Err(ImportError::Format);
        }
        if sql == want_sql {
            continue;
        }
        // The prior release tolerated whitespace and ASCII case changes.
        // Its normalization also removes whitespace in literal CHECK values.
        // Preserve quoted bytes and require exact SQL for commented bodies.
        let normalize = |conn| {
            normalized_object_sql(conn, &kind, &name, LABEL).map_err(|_| ImportError::Format)
        };
        if normalize(db)? != normalize(expected)?
            || [&sql, &want_sql]
                .iter()
                .any(|text| text.contains("--") || text.contains("/*"))
            || sql_words(&sql).ne(sql_words(&want_sql))
            || ['\'', '"', '`'].iter().any(|&quote| {
                sql.split(quote)
                    .skip(1)
                    .step_by(2)
                    .ne(want_sql.split(quote).skip(1).step_by(2))
            })
        {
            return Err(ImportError::Format);
        }
    }
    Ok(())
}

fn catalog(db: &Connection) -> Result<Connection> {
    let expected = Connection::open_in_memory()?;
    expected.execute_batch("PRAGMA foreign_keys=ON;")?;
    let mut ledger = Vec::new();
    for (version, checksum, sql) in super::catalog::CATALOG {
        if format!("{:x}", Sha256::digest(sql.as_bytes())) != checksum {
            return Err(ImportError::Format);
        }
        // Historical data seeds ran in the original store. We only need
        // the definitions here and never execute input-supplied SQL.
        expected.execute_batch(sql)?;
        ledger.push((version, checksum));
    }
    if ledger.len() != 33 || ledger.last().map(|v| v.0) != Some(SOURCE_VERSION) {
        return Err(ImportError::Format);
    }
    check_definitions(db, &expected)?;
    let mut st =
        db.prepare("SELECT version,checksum,applied_at FROM schema_migrations ORDER BY version")?;
    let mut rows = st.query([])?;
    for (version, checksum) in ledger {
        let row = rows.next()?.ok_or(ImportError::Format)?;
        if row.get_ref(0)? != ValueRef::Text(version.as_bytes())
            || row.get_ref(1)? != ValueRef::Text(checksum.as_bytes())
            || !matches!(row.get_ref(2)?,ValueRef::Text(v) if !v.is_empty() && !v.contains(&0) && std::str::from_utf8(v).is_ok())
        {
            return Err(ImportError::Format);
        }
    }
    if rows.next()?.is_some() {
        return Err(ImportError::Format);
    }
    Ok(expected)
}

fn layout(expected: &Connection) -> Result<Vec<Arc<Table>>> {
    let mut pending = BTreeMap::new();
    let mut accepted = BTreeSet::new();
    let mut ordered = Vec::new();
    for (kind, name, _, _) in objects(expected)? {
        if kind != "table" || name == "schema_migrations" {
            continue;
        }
        let parents = expected
            .prepare("SELECT \"table\" FROM pragma_foreign_key_list(?1)")?
            .query_map([&name], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<BTreeSet<_>>>()?;
        pending.insert(name, parents);
    }
    while !pending.is_empty() {
        let name = pending
            .iter()
            .find(|(_, refs)| refs.is_subset(&accepted))
            .map(|(n, _)| n.clone())
            .ok_or(ImportError::Format)?;
        pending.remove(&name);
        let mut st = expected
            .prepare("SELECT name,type,\"notnull\",pk FROM pragma_table_info(?1) ORDER BY cid")?;
        let mut rows = st.query([&name])?;
        let mut columns = Vec::new();
        let mut keys = BTreeMap::new();
        while let Some(row) = rows.next()? {
            let key: u32 = row.get(3)?;
            if key > 0 {
                keys.insert(key, columns.len());
            }
            columns.push(Column {
                name: row.get(0)?,
                kind: match row.get::<_, String>(1)?.as_str() {
                    "TEXT" => Kind::Text,
                    "INTEGER" => Kind::Integer,
                    "BLOB" => Kind::Blob,
                    _ => return Err(ImportError::Format),
                },
                required: key > 0 || row.get::<_, bool>(2)?,
            });
        }
        if keys.is_empty() {
            return Err(ImportError::Format);
        }
        accepted.insert(name.clone());
        ordered.push(Arc::new(Table {
            name,
            columns,
            key: keys.into_values().collect(),
        }));
    }
    if ordered.len() != 54 || ordered.iter().map(|t| t.columns.len()).sum::<usize>() != 434 {
        return Err(ImportError::Format);
    }
    Ok(ordered)
}

fn counters(db: &Connection) -> Result<Counters> {
    let mut found = BTreeMap::new();
    let mut st = db.prepare("SELECT name,seq FROM sqlite_sequence")?;
    let mut rows = st.query([])?;
    while let Some(row) = rows.next()? {
        let name: String = row.get(0)?;
        let value: i64 = row.get(1).map_err(|_| ImportError::Sequence)?;
        if !(0..i64::MAX).contains(&value) || found.insert(name, value).is_some() {
            return Err(ImportError::Sequence);
        }
    }
    fn checked(
        db: &Connection,
        values: &mut BTreeMap<String, i64>,
        table: &str,
        key: &str,
    ) -> Result<i64> {
        let sql = format!("SELECT min({key}),max({key}) FROM {table}");
        let (min, max): (Option<i64>, Option<i64>) =
            db.query_row(&sql, [], |row| Ok((row.get(0)?, row.get(1)?)))?;
        let high = values.remove(table).unwrap_or(0);
        if min.is_some_and(|n| n <= 0) || max.is_some_and(|n| n > high) {
            return Err(ImportError::Sequence);
        }
        Ok(high)
    }
    let flow = checked(db, &mut found, "oidc_authorization_flows", "flow_sequence")?;
    let request = checked(
        db,
        &mut found,
        "application_authorization_requests",
        "request_sequence",
    )?;
    if !found.is_empty()
        || db
            .query_row(
                "SELECT 1 FROM oidc_subject_flow_watermarks WHERE last_flow_sequence>?1 LIMIT 1",
                [flow],
                |_| Ok(()),
            )
            .optional()?
            .is_some()
    {
        return Err(ImportError::Sequence);
    }
    Ok(Counters { flow, request })
}

fn check_rows(db: &Connection, keys: Option<&CredentialKeyRing>) -> Result<()> {
    if db.query_row("PRAGMA integrity_check(1)", [], |row| {
        row.get::<_, String>(0)
    })? != "ok"
        || db
            .query_row("PRAGMA foreign_key_check", [], |_| Ok(()))
            .optional()?
            .is_some()
    {
        return Err(ImportError::Integrity);
    }
    let valid: bool = db.query_row(include_str!("integrity.sql"), [], |row| row.get(0))?;
    if !valid {
        return Err(ImportError::Integrity);
    }
    super::records::check(db)?;
    sqlite_material::verify(db, keys)
}

/// Iterate by full primary key without relying on rowid. The same immutable
/// source transaction supplies the verification pass and the load pass.
fn scan(
    db: &Connection,
    table: &Table,
    issues: &mut SourceIssues,
    mut visit: impl FnMut(Vec<Cell>, usize) -> Result<()>,
) -> Result<()> {
    let sql = format!(
        "SELECT {} FROM {} ORDER BY {}",
        table.fields(),
        table.name,
        table.order()
    );
    let mut st = db.prepare(&sql)?;
    let mut rows = st.query([])?;
    let mut ordinal = 0;
    while let Some(row) = rows.next()? {
        ordinal += 1;
        let mut values = Vec::with_capacity(table.columns.len());
        let mut size = 0;
        for (i, column) in table.columns.iter().enumerate() {
            match Cell::from_source(row.get_ref(i)?, column) {
                Ok(cell) => {
                    size += cell.size();
                    values.push(cell);
                }
                Err(reason) => issues.add(&table.name, &column.name, ordinal, reason),
            }
        }
        if values.len() == table.columns.len() {
            visit(values, size)?;
        }
    }
    Ok(())
}

impl Source {
    pub fn prepare(path: &Path, keys: Option<&CredentialKeyRing>) -> Result<Self> {
        let backup = Backup::open(path)?;
        let db = backup.connect()?;
        if db.query_row("PRAGMA encoding", [], |row| row.get::<_, String>(0))? != "UTF-8" {
            return Err(ImportError::Format);
        }
        let tables = layout(&catalog(&db)?)?;
        let mut fingerprints = Vec::new();
        let mut max_row_bytes = Vec::new();
        let mut issues = SourceIssues::default();
        for table in &tables {
            let mut fingerprint = Fingerprint::new(table);
            let mut largest = 0;
            scan(&db, table, &mut issues, |row, size| {
                largest = largest.max(size);
                fingerprint.row(&row);
                Ok(())
            })?;
            fingerprints.push(fingerprint.finish(table));
            max_row_bytes.push(largest);
        }
        if !issues.is_empty() {
            return Err(ImportError::Rows(issues));
        }
        let counters = counters(&db)?;
        check_rows(&db, keys)?;
        let report = ImportReport {
            source_version: SOURCE_VERSION,
            rows: fingerprints.iter().map(|f| f.rows).sum(),
            tables: fingerprints,
            counters,
            schema: None,
        };
        backup.check()?;
        Ok(Self {
            db,
            backup,
            plan: Arc::new(Plan {
                tables,
                max_row_bytes,
                report,
            }),
        })
    }

    pub fn stream(self, sender: mpsc::Sender<Batch>) -> Result<()> {
        self.backup.check()?;
        for table in &self.plan.tables {
            let mut rows = Vec::new();
            let mut bytes = 0;
            let mut first_row = 1;
            let mut send = |rows: Vec<Vec<Cell>>| {
                let count = rows.len() as u64;
                sender
                    .blocking_send(Batch {
                        table: Arc::clone(table),
                        first_row,
                        rows,
                    })
                    .map_err(|_| ImportError::Interrupted)?;
                first_row += count;
                Ok::<(), ImportError>(())
            };
            let mut issues = SourceIssues::default();
            scan(&self.db, table, &mut issues, |values, size| {
                if !rows.is_empty() && (rows.len() >= PAGE_ROWS || bytes + size > PAGE_BYTES) {
                    send(std::mem::take(&mut rows))?;
                    bytes = 0;
                }
                rows.push(values);
                bytes += size;
                Ok(())
            })?;
            if !issues.is_empty() {
                return Err(ImportError::Rows(issues));
            }
            if !rows.is_empty() {
                send(rows)?;
            }
        }
        self.backup.check()
    }
}
