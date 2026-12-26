//! Preserve SQLite's actual Unicode token boundaries, diacritic folding,
//! punctuation and token order. SQLite is used as an in-memory tokenizer
//! only. The shared history lives exclusively in PostgreSQL.
use rusqlite::Connection;

pub(in crate::runtime) struct Tokenizer(Connection);

impl Tokenizer {
    /// Construct on the writer or a blocking query worker.
    pub(in crate::runtime) fn new() -> rusqlite::Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(
            "PRAGMA temp_store = MEMORY;
             CREATE VIRTUAL TABLE document USING fts5(
               text, tokenize = 'unicode61 remove_diacritics 2'
             );
             CREATE VIRTUAL TABLE tokens USING fts5vocab(document, 'instance');",
        )?;
        Ok(Self(conn))
    }

    /// A single ASCII space between each pair of consecutive tokens.
    /// Rolling back leaves no searchable rows or accumulated index segments.
    pub(in crate::runtime) fn tokens(&mut self, text: &str) -> rusqlite::Result<String> {
        let tx = self.0.transaction()?;
        tx.prepare_cached("INSERT INTO document(rowid,text) VALUES(1,?1)")?
            .execute([text])?;
        let tokens = tx
            .prepare_cached(
                "SELECT coalesce(group_concat(term, ' ' ORDER BY offset), '') FROM tokens",
            )?
            .query_row([], |row| row.get(0))?;
        tx.rollback()?;
        Ok(tokens)
    }
}

#[cfg(test)]
#[test]
fn unicode_tokens_are_ordered_and_separate_for_each_document() {
    let mut tokenizer = Tokenizer::new().unwrap();
    assert_eq!(
        tokenizer.tokens("Été sÖme:jIRA.foo—été").unwrap(),
        "ete some jira foo ete"
    );
    assert_eq!(tokenizer.tokens("**").unwrap(), "");
    assert_eq!(tokenizer.tokens("a_B café").unwrap(), "a b cafe");
    assert_eq!(tokenizer.tokens(&"z".repeat(8_192)).unwrap().len(), 8_192);
}
