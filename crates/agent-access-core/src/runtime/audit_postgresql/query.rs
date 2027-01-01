//! PostgreSQL history reads. Each page and timeline starts a fresh, verified
//! snapshot on a pool separate from both the audit writer and managed data.
//! Visibility belongs in the SQL before ordering and the page limit.

use std::sync::Arc;

use serde_json::value::RawValue;
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{Instant, timeout_at},
};
use tokio_postgres::{
    Row,
    error::SqlState,
    types::{ToSql, Type},
};
use uuid::Uuid;

use super::Tokenizer;
use crate::{
    AUDIT_QUERY_MAX_LIMIT, AUDIT_TIMELINE_MAX_ITEMS, AuditActionFilter, AuditEventFilters,
    AuditEventsPage, AuditEventsQuery, AuditPosition, AuditQueryError, AuditQueryLimits,
    AuditSearch, AuditSearchTerm, AuditTieBreaker, AuditVisibility,
    postgresql::{
        audit::{self, AuditError, AuditPostgresqlConfig},
        driver::{Driver, Outcome},
    },
};

type Result<T> = std::result::Result<T, AuditQueryError>;

#[derive(Debug)]
pub(in crate::runtime) struct AuditReaderPool {
    driver: Driver,
    store_id: Uuid,
    limits: AuditQueryLimits,
    admitted: Arc<Semaphore>,
    executing: Arc<Semaphore>,
}

impl AuditReaderPool {
    pub(in crate::runtime) fn new(config: &AuditPostgresqlConfig, store_id: Uuid) -> Self {
        Self::with_limits(config, store_id, AuditQueryLimits::default())
    }

    fn with_limits(
        config: &AuditPostgresqlConfig,
        store_id: Uuid,
        limits: AuditQueryLimits,
    ) -> Self {
        Self {
            driver: config.reader_driver(),
            store_id,
            limits,
            admitted: Arc::new(Semaphore::new(limits.connections + limits.waiting)),
            executing: Arc::new(Semaphore::new(limits.connections)),
        }
    }

    /// A single budget includes queueing, tokenization, checkout, verification,
    /// execution and JSON validation. Dropping a transaction interrupts the
    /// driver and discards its connection unless it has already finished.
    async fn run(
        &self,
        prepare: impl FnOnce() -> Result<Statement> + Send + 'static,
    ) -> Result<AuditEventsPage> {
        let deadline = Instant::now() + self.limits.deadline;
        let admitted = self
            .admitted
            .clone()
            .try_acquire_owned()
            .map_err(|_| AuditQueryError::ConcurrencyLimited)?;
        let result = timeout_at(deadline, async {
            let executing = self
                .executing
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| AuditQueryError::StorageUnavailable)?;
            let permits = Arc::new(Permits {
                _admitted: admitted,
                _executing: executing,
            });
            let statement = worker(permits.clone(), deadline, prepare).await?;
            let limit = statement.limit;
            let rows = self.read(statement, deadline).await?;
            worker(permits, deadline, move || page(rows, limit, deadline)).await
        })
        .await
        .map_err(|_| AuditQueryError::Timeout)?;
        // The driver enforces the same deadline and may finish first.
        check_deadline(deadline)?;
        result
    }

    async fn read(&self, statement: Statement, deadline: Instant) -> Result<Vec<Row>> {
        check_deadline(deadline)?;
        let tx = audit::begin_read(&self.driver, self.store_id, deadline)
            .await
            .map_err(failure)?;
        let params = statement
            .values
            .iter()
            .map(|(value, kind)| (value.as_ref() as &(dyn ToSql + Sync), kind.clone()))
            .collect::<Vec<_>>();
        match tx.query_typed(&statement.sql, &params).await {
            Ok(rows) => {
                tx.commit().await.map_err(|err| failure(err.into()))?;
                Ok(rows)
            }
            Err(err) => {
                let _ = tx.rollback().await;
                Err(failure(err.into()))
            }
        }
    }
}

// Blocking tasks keep their slots through completion even if a client leaves
// or its deadline expires while a worker is handling a large stored record.
struct Permits {
    _admitted: OwnedSemaphorePermit,
    _executing: OwnedSemaphorePermit,
}

async fn worker<T: Send + 'static>(
    permits: Arc<Permits>,
    deadline: Instant,
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    let span = tracing::Span::current();
    tokio::task::spawn_blocking(move || {
        let _permits = permits;
        let _span = span.enter();
        check_deadline(deadline)?;
        work()
    })
    .await
    .map_err(|_| AuditQueryError::Failed("audit query worker failed".into()))?
}

fn check_deadline(deadline: Instant) -> Result<()> {
    if Instant::now() >= deadline {
        return Err(AuditQueryError::Timeout);
    }
    Ok(())
}

fn failure(error: AuditError) -> AuditQueryError {
    let AuditError::Driver(driver) = error else {
        // Identity, schema and grants are verified on every snapshot.
        return AuditQueryError::StorageUnavailable;
    };
    match driver.code() {
        Some(code)
            if code == &SqlState::QUERY_CANCELED || code == &SqlState::LOCK_NOT_AVAILABLE =>
        {
            AuditQueryError::Timeout
        }
        Some(code)
            if code == &SqlState::INSUFFICIENT_PRIVILEGE
                || code == &SqlState::INVALID_SCHEMA_NAME
                || code == &SqlState::UNDEFINED_TABLE =>
        {
            AuditQueryError::StorageUnavailable
        }
        _ if driver.outcome() == Outcome::Failed => {
            // DriverError carries sanitized categories, never server details.
            AuditQueryError::Failed(driver.to_string())
        }
        _ => AuditQueryError::StorageUnavailable,
    }
}

pub(in crate::runtime) async fn list_events(
    pool: &AuditReaderPool,
    query: AuditEventsQuery,
) -> Result<AuditEventsPage> {
    pool.run(move || Statement::list(query)).await
}

pub(in crate::runtime) async fn request_timeline(
    pool: &AuditReaderPool,
    broker_request_id: String,
    visibility: AuditVisibility,
) -> Result<Vec<Box<RawValue>>> {
    let page = pool
        .run(move || {
            let mut conditions = Conditions::visible_to(visibility);
            conditions.compare("broker_request_id =", broker_request_id, Type::TEXT);
            Ok(conditions.select(AUDIT_TIMELINE_MAX_ITEMS, false))
        })
        .await?;
    Ok(page.items)
}

type Values = Vec<(Box<dyn ToSql + Send + Sync>, Type)>;

struct Statement {
    sql: String,
    values: Values,
    limit: usize,
}

impl Statement {
    fn list(query: AuditEventsQuery) -> Result<Self> {
        if !(1..=AUDIT_QUERY_MAX_LIMIT).contains(&query.limit) {
            return Err(AuditQueryError::Failed("invalid audit page size".into()));
        }
        let mut conditions = Conditions::visible_to(query.visibility);
        conditions.filters(query.filters)?;
        if let Some(after) = query.after {
            let AuditTieBreaker::Postgresql(id) = after.id else {
                return Err(AuditQueryError::Failed("wrong audit cursor backend".into()));
            };
            let ts = conditions.bind(after.ts_us, Type::INT8);
            let id = conditions.bind(id, Type::UUID);
            conditions
                .clauses
                .push(format!("(ts_us, audit_id) < ({ts}, {id})"));
        }
        Ok(conditions.select(query.limit, true))
    }
}

#[derive(Default)]
struct Conditions {
    clauses: Vec<String>,
    values: Values,
}

impl Conditions {
    fn bind(&mut self, value: impl ToSql + Send + Sync + 'static, kind: Type) -> String {
        self.values.push((Box::new(value), kind));
        format!("${}", self.values.len())
    }

    fn compare(
        &mut self,
        expression: &'static str,
        value: impl ToSql + Send + Sync + 'static,
        kind: Type,
    ) {
        let parameter = self.bind(value, kind);
        self.clauses.push(format!("{expression} {parameter}"));
    }

    fn visible_to(visibility: AuditVisibility) -> Self {
        let mut conditions = Self::default();
        match visibility {
            AuditVisibility::Global => {}
            AuditVisibility::Principal(principal) => {
                conditions.compare("principal =", principal, Type::TEXT);
                // Gap summaries use a system principal. A user with that name
                // must never see losses affecting the entire broker.
                conditions
                    .clauses
                    .push("NOT (service = 'broker' AND action = 'audit.gap')".into());
            }
            AuditVisibility::Services(services) => {
                // ANY on an empty array is false. Unscoped rows never match.
                let services = services.into_iter().collect::<Vec<_>>();
                let parameter = conditions.bind(services, Type::TEXT_ARRAY);
                conditions
                    .clauses
                    .push(format!("scope_service = ANY({parameter})"));
            }
        }
        conditions
    }

    fn filters(&mut self, filters: AuditEventFilters) -> Result<()> {
        if let Some(from) = filters.from_us {
            self.compare("ts_us >=", from, Type::INT8);
        }
        if let Some(to) = filters.to_us {
            self.compare("ts_us <", to, Type::INT8);
        }
        for (expression, value) in [
            ("principal =", filters.principal),
            ("service =", filters.service),
            ("scope_service =", filters.scope_service),
            ("reason_code =", filters.reason_code),
            ("token_id =", filters.token_id),
            ("grant_id =", filters.grant_id),
            ("node_id =", filters.node),
        ] {
            if let Some(value) = value {
                self.compare(expression, value, Type::TEXT);
            }
        }
        for (expression, value) in [("decision =", filters.decision), ("phase =", filters.phase)] {
            if let Some(value) = value {
                self.compare(expression, value, Type::TEXT);
            }
        }
        match filters.action {
            Some(AuditActionFilter::Exact(action)) => self.compare("action =", action, Type::TEXT),
            Some(AuditActionFilter::Prefix(prefix)) => {
                // A validated prefix ends with a dot. Under C collation the
                // next byte (slash) is the exclusive upper bound.
                let stem = prefix
                    .strip_suffix('.')
                    .ok_or_else(|| AuditQueryError::Failed("invalid audit action prefix".into()))?;
                self.compare("action <", format!("{stem}/"), Type::TEXT);
                self.compare("action >=", prefix, Type::TEXT);
            }
            None => {}
        }
        if let Some(request_id) = filters.request_id {
            let id = self.bind(request_id, Type::TEXT);
            self.clauses.push(format!(
                "(broker_request_id = {id} OR agent_request_id = {id})"
            ));
        }
        if let Some(search) = filters.search {
            self.search(search)?;
        }
        Ok(())
    }

    /// The writer pads normalized tokens with spaces on both sides. Require
    /// both boundaries for literal words and phrases. A prefix matches any
    /// ending of its final token. Punctuation alone cannot match any record.
    fn search(&mut self, search: AuditSearch) -> Result<()> {
        let failed = |_| AuditQueryError::Failed("could not tokenize audit search".into());
        let mut tokenizer = Tokenizer::new().map_err(failed)?;
        let mut any = false;
        for term in search.terms {
            let (text, prefix) = match term {
                AuditSearchTerm::Word { text, prefix } => (text, prefix),
                AuditSearchTerm::Phrase(text) => (text, false),
            };
            let tokens = tokenizer.tokens(&text).map_err(failed)?;
            if tokens.is_empty() {
                continue;
            }
            any = true;
            let suffix = if prefix { "" } else { " " };
            let value = self.bind(format!(" {tokens}{suffix}"), Type::TEXT);
            self.clauses
                .push(format!("strpos(search_text, {value}) > 0"));
        }
        if !any {
            self.clauses.push("FALSE".into());
        }
        Ok(())
    }

    fn select(mut self, limit: usize, newest_first: bool) -> Statement {
        let predicate = if self.clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", self.clauses.join(" AND "))
        };
        let (order, count) = if newest_first {
            ("DESC", limit + 1)
        } else {
            ("ASC", limit)
        };
        let count = self.bind(count as i64, Type::INT8);
        // Only sort keys while applying visibility, filters and the limit.
        // Retrieve the unmodified JSON for this page in the same snapshot.
        let sql = format!(
            "WITH page AS MATERIALIZED (
                 SELECT ts_us, audit_id FROM broker_audit.events {predicate}
                 ORDER BY ts_us {order}, audit_id {order} LIMIT {count}
             )
             SELECT p.ts_us, p.audit_id, e.record_json FROM page p
             JOIN broker_audit.events e USING (audit_id)
             ORDER BY p.ts_us {order}, p.audit_id {order}"
        );
        Statement {
            sql,
            values: self.values,
            limit,
        }
    }
}

fn page(mut rows: Vec<Row>, limit: usize, deadline: Instant) -> Result<AuditEventsPage> {
    let invalid = |_| AuditQueryError::Failed("invalid PostgreSQL audit row".into());
    let next = if rows.len() > limit {
        rows.truncate(limit);
        let row = &rows[limit - 1];
        Some(AuditPosition {
            ts_us: row.try_get(0).map_err(invalid)?,
            id: AuditTieBreaker::Postgresql(row.try_get(1).map_err(invalid)?),
        })
    } else {
        None
    };
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        check_deadline(deadline)?;
        let json = row.try_get(2).map_err(invalid)?;
        items.push(
            RawValue::from_string(json)
                .map_err(|_| AuditQueryError::Failed("invalid stored audit JSON".into()))?,
        );
    }
    Ok(AuditEventsPage { items, next })
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_access_provider::{Decision, ReasonCode};
    use serde_json::{Value, json};
    use std::time::Duration;

    use crate::{
        AuditListRoute, parse_audit_list_query,
        postgresql::{audit::fixture, test_support::test_client},
        runtime::{
            MatchedGrantAudit, StampedAuditRecord,
            audit_postgresql::{
                Attempt,
                append::{self, Event},
            },
            tests::test_audit_record,
        },
    };

    const REQUEST: &str = "93d6943c-3769-49c4-b166-351499075e49";

    fn record(id: u128, principal: &str, service: &str, action: &str) -> StampedAuditRecord {
        let mut record = test_audit_record();
        record.timestamp = "2026-01-02T03:04:05Z".into();
        record.broker_request_id = REQUEST.into();
        record.agent_request_id = format!("agent-{id}");
        record.principal = principal.into();
        record.service = service.into();
        record.action = action.into();
        let mut stamped = StampedAuditRecord::new(record, "node-one");
        stamped.audit_id = Uuid::from_u128(id).to_string();
        stamped
    }

    async fn insert(config: &AuditPostgresqlConfig, id: Uuid, records: Vec<StampedAuditRecord>) {
        let events = tokio::task::spawn_blocking(move || {
            let mut tokenizer = Tokenizer::new().unwrap();
            records
                .iter()
                .enumerate()
                .map(|(index, record)| Event::new(index, record, &mut tokenizer).unwrap())
                .collect::<Vec<_>>()
        })
        .await
        .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let matches = append::write(
            &config.writer_driver(),
            id,
            &events,
            Attempt::Deferred(deadline),
        )
        .await
        .unwrap();
        assert_eq!(matches, vec![true; events.len()]);
    }

    fn query(raw: &str, visibility: AuditVisibility) -> AuditEventsQuery {
        let params = parse_audit_list_query(Some(raw), AuditListRoute::Admin).unwrap();
        AuditEventsQuery {
            visibility,
            filters: AuditEventFilters::from_params(params.filters, AuditListRoute::Admin).unwrap(),
            after: None,
            limit: params.limit,
        }
    }

    fn ids(items: &[Box<RawValue>]) -> Vec<u128> {
        items
            .iter()
            .map(|item| {
                let record: Value = serde_json::from_str(item.get()).unwrap();
                Uuid::parse_str(record["auditId"].as_str().unwrap())
                    .unwrap()
                    .as_u128()
            })
            .collect()
    }

    fn services(names: &[&str]) -> AuditVisibility {
        AuditVisibility::Services(names.iter().map(|name| name.to_string()).collect())
    }

    #[tokio::test]
    async fn filters_and_literal_search_use_the_same_projection_as_sqlite() {
        let (_db, config, id) = fixture().await;
        let mut one = record(1, "alice", "fake", "echo");
        one.record.timestamp = "2026-01-02T03:04:04.999999Z".into();
        one.record.provider_audit = Some(json!({"note": "Été issue.view summary"}));
        one.record.identity_source = Some(
            serde_json::from_value(json!({
                "name": "broker", "type": "broker_tokens", "tokenHeader": "Authorization",
                "tokenScheme": "Bearer", "tokenId": "tok-alice",
            }))
            .unwrap(),
        );
        one.record.matched_grant = Some(MatchedGrantAudit {
            grant_id: Some("g-fake".into()),
            grant_version: Some(1),
            config_index: None,
            policy_generation: None,
            priority: None,
            subject: "user:alice".into(),
            resources: Default::default(),
            execution_contexts: vec![],
        });
        let original = serde_json::to_string(&one).unwrap();
        let mut two = record(2, "bob", "jira", "project.view");
        two.record.decision = Decision::Deny;
        two.record.reason_code = Some(ReasonCode::ServiceActionDenied.into());
        two.record.provider_audit = Some(json!({"note":"view issue jiraworkflow"}));
        two.node_id = "node-two".into();
        let mut three = record(3, "alice", "broker", "admin.policy.grants.create");
        three.record.provider_audit = Some(json!({"management": {
            "operation":"admin.policy.grants.create", "targetService":"fake", "phase":"preflight"
        }}));
        let mut four = record(4, "bob", "broker", "tokens.list");
        four.record.provider_audit = Some(json!({"note":"near a or b col x unbalanced"}));
        four.record.broker_request_id = "agent-2".into();
        insert(&config, id, vec![one, two, three, four]).await;
        let pool = AuditReaderPool::new(&config, id);
        for (raw, expected) in [
            ("", vec![4, 3, 2, 1]),
            ("principal=alice", vec![3, 1]),
            ("principal=alice%27+OR+TRUE+--", vec![]),
            ("service=broker", vec![4, 3]),
            ("scopeService=fake", vec![3, 1]),
            ("action=admin.policy.*", vec![3]),
            ("action=project.view", vec![2]),
            ("decision=deny", vec![2]),
            ("reasonCode=service_action_denied", vec![2]),
            ("phase=preflight", vec![3]),
            ("tokenId=tok-alice", vec![1]),
            ("grantId=g-fake", vec![1]),
            ("node=node-two", vec![2]),
            ("requestId=agent-2", vec![4, 2]),
            (
                "from=2026-01-02T03:04:04.999999Z&to=2026-01-02T03:04:05Z",
                vec![1],
            ),
            ("from=2026-01-02T03:04:05Z", vec![4, 3, 2]),
            ("q=ETE", vec![1]),
            ("q=issue+view", vec![2, 1]),
            ("q=%22issue+view%22", vec![1]),
            ("q=issue.vie*", vec![1]),
            ("q=jiraw*", vec![2]),
            ("q=jiraw", vec![]),
            ("q=note:issue", vec![]),
            ("q=*", vec![]),
            ("q=NEAR(+a+OR+b+)+col:x+%22unbalanced", vec![4]),
            ("q=AND+issue", vec![]),
        ] {
            let page = list_events(&pool, query(raw, AuditVisibility::Global))
                .await
                .unwrap();
            assert_eq!(ids(&page.items), expected, "{raw}");
            assert!(page.next.is_none());
        }
        let page = list_events(&pool, query("grantId=g-fake", services(&["fake"])))
            .await
            .unwrap();
        assert_eq!(page.items[0].get(), original);
        // Even a matching agent ID in a different request never enters a timeline.
        let items = request_timeline(&pool, "agent-2".into(), AuditVisibility::Global)
            .await
            .unwrap();
        assert_eq!(ids(&items), [4]);
        for visibility in [
            services(&[]),
            services(&["fake"]),
            AuditVisibility::Principal("carol".into()),
        ] {
            let page = list_events(&pool, query("requestId=agent-2", visibility.clone()))
                .await
                .unwrap();
            assert!(page.items.is_empty());
            assert!(
                request_timeline(&pool, "agent-2".into(), visibility)
                    .await
                    .unwrap()
                    .is_empty()
            );
        }

        insert(
            &config,
            id,
            vec![
                record(5, "broker", "broker", "audit.gap"),
                record(6, "broker", "fake", "audit.gap"),
            ],
        )
        .await;
        for (visibility, expected) in [
            (AuditVisibility::Global, vec![6, 5]),
            (services(&["fake"]), vec![6]),
            (AuditVisibility::Principal("broker".into()), vec![6]),
        ] {
            let page = list_events(&pool, query("action=audit.gap", visibility))
                .await
                .unwrap();
            assert_eq!(ids(&page.items), expected);
        }
        let own = request_timeline(
            &pool,
            REQUEST.into(),
            AuditVisibility::Principal("broker".into()),
        )
        .await
        .unwrap();
        assert_eq!(ids(&own), [6]);
    }

    #[tokio::test]
    async fn fresh_reader_applies_current_visibility_to_cursors_and_late_writes() {
        let (_db, config, id) = fixture().await;
        let first = AuditReaderPool::new(&config, id);
        insert(
            &config,
            id,
            vec![
                record(10, "bob", "fake", "echo"),
                record(20, "alice", "jira", "project.view"),
                record(30, "alice", "jira", "project.view"),
                record(40, "alice", "fake", "echo"),
            ],
        )
        .await;
        let first_page = query("decision=allow&limit=2", AuditVisibility::Global);
        let binding = crate::AuditCursorBinding {
            route: AuditListRoute::Admin,
            principal: "alice",
            store_type: crate::AuditStoreType::Postgresql,
            database_id: &id.to_string(),
        };
        let filters = first_page.filters.clone();
        let page = list_events(&first, first_page).await.unwrap();
        assert_eq!(ids(&page.items), [40, 30]);
        let after = page.next.unwrap();
        assert_eq!(after.id, AuditTieBreaker::Postgresql(Uuid::from_u128(30)));
        let cursor = binding.encode(&filters, after).unwrap();
        drop(first);

        // The previous writer can finish after a successor has served a page.
        // A late record newer than the cursor is visible on a fresh first page.
        let second = AuditReaderPool::new(&config, id);
        let (filters, after) = binding.decode(&cursor).unwrap();
        insert(
            &config,
            id,
            vec![
                record(25, "alice", "fake", "echo"),
                record(35, "bob", "fake", "echo"),
            ],
        )
        .await;
        for (visibility, expected, timeline) in [
            (services(&["fake"]), vec![25, 10], vec![10, 25, 35, 40]),
            (services(&["jira"]), vec![20], vec![20, 30]),
            (services(&[]), vec![], vec![]),
            (
                AuditVisibility::Principal("alice".into()),
                vec![25, 20],
                vec![20, 25, 30, 40],
            ),
            (
                AuditVisibility::Global,
                vec![25, 20, 10],
                vec![10, 20, 25, 30, 35, 40],
            ),
        ] {
            let mut request = query("", visibility.clone());
            request.filters = filters.clone();
            request.after = Some(after);
            let page = list_events(&second, request).await.unwrap();
            assert_eq!(ids(&page.items), expected);
            assert!(page.next.is_none());
            let records = request_timeline(&second, REQUEST.into(), visibility)
                .await
                .unwrap();
            assert_eq!(ids(&records), timeline);
        }
        let page = list_events(&second, query("limit=2", AuditVisibility::Global))
            .await
            .unwrap();
        assert_eq!(ids(&page.items), [40, 35]);
        let mut request = query("", AuditVisibility::Global);
        request.after = Some(AuditPosition {
            id: AuditTieBreaker::Sqlite(30),
            ..after
        });
        assert!(list_events(&second, request).await.is_err());
        let wrong_store = AuditReaderPool::new(&config, Uuid::new_v4());
        assert_eq!(
            request_timeline(&wrong_store, REQUEST.into(), AuditVisibility::Global)
                .await
                .unwrap_err(),
            AuditQueryError::StorageUnavailable,
        );
        assert_eq!(
            list_events(&wrong_store, query("", AuditVisibility::Global))
                .await
                .unwrap_err(),
            AuditQueryError::StorageUnavailable,
        );

        insert(
            &config,
            id,
            (100..206)
                .map(|n| record(n, "bob", "fake", "echo"))
                .collect(),
        )
        .await;
        let records = request_timeline(&second, REQUEST.into(), AuditVisibility::Global)
            .await
            .unwrap();
        assert_eq!(records.len(), AUDIT_TIMELINE_MAX_ITEMS);
        let ordered = ids(&records);
        assert!(ordered.windows(2).all(|pair| pair[0] < pair[1]));
        assert_eq!(ordered[0], 10);
    }

    #[tokio::test]
    async fn queue_limit_deadline_and_disconnect_release_read_capacity() {
        let (db, config, id) = fixture().await;
        let limits = AuditQueryLimits {
            connections: 1,
            waiting: 1,
            deadline: Duration::from_secs(5),
        };
        let pool = AuditReaderPool::with_limits(&config, id, limits);
        let request = || query("", AuditVisibility::Global);
        let owner = test_client(db.config()).await;
        owner
            .batch_execute("BEGIN; LOCK TABLE broker_audit.events IN ACCESS EXCLUSIVE MODE")
            .await
            .unwrap();
        let mut running = Box::pin(list_events(&pool, request()));
        // Observe the production SELECT actually waiting in PostgreSQL before
        // filling its one waiting slot, then disconnect the first caller.
        let blocked = async {
            loop {
                let row = owner.query_one(
                    "SELECT EXISTS(SELECT FROM pg_locks WHERE relation = 'broker_audit.events'::regclass AND NOT granted)",
                    &[],
                ).await.unwrap();
                if row.get::<_, bool>(0) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::select! {
            result = &mut running => panic!("read completed before lock observation: {result:?}"),
            () = blocked => {}
        }
        let mut waiting = Box::pin(list_events(&pool, request()));
        assert!(futures_util::poll!(&mut waiting).is_pending());
        assert_eq!(
            list_events(&pool, request()).await.unwrap_err(),
            AuditQueryError::ConcurrencyLimited
        );
        drop(running);
        owner.batch_execute("ROLLBACK").await.unwrap();
        assert!(waiting.await.unwrap().items.is_empty());

        let fast = AuditReaderPool::with_limits(
            &config,
            id,
            AuditQueryLimits {
                deadline: Duration::from_millis(150),
                ..limits
            },
        );
        let held = fast.executing.acquire().await.unwrap();
        assert_eq!(
            list_events(&fast, request()).await.unwrap_err(),
            AuditQueryError::Timeout
        );
        drop(held);
        owner
            .batch_execute("BEGIN; LOCK TABLE broker_audit.events IN ACCESS EXCLUSIVE MODE")
            .await
            .unwrap();
        assert_eq!(
            request_timeline(&fast, REQUEST.into(), AuditVisibility::Global)
                .await
                .unwrap_err(),
            AuditQueryError::Timeout
        );
        owner.batch_execute("ROLLBACK").await.unwrap();
        assert_eq!(fast.admitted.available_permits(), 2);
        assert_eq!(fast.executing.available_permits(), 1);
        assert!(
            list_events(&pool, request())
                .await
                .unwrap()
                .items
                .is_empty()
        );
    }
}
