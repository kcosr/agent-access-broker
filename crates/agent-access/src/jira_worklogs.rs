mod search;

use super::{
    CliContext, JiraContentFormatArg, NORMALIZED_CONTENT_FILE_HELP, OutputContentFormatArg,
    insert_jira_content_inputs, run_typed_invoke_value,
};
use anyhow::Result;
use clap::{Args, Subcommand};
use serde::Serialize;
use serde_json::Value;
use std::path::PathBuf;

#[derive(Debug, Subcommand)]
pub(super) enum WorklogCommand {
    /// Find candidate issues only. Use separately authorized list to verify entries.
    Search(search::Search),
    /// List one page of worklogs in creation order.
    List(WorklogPage),
    /// Read a worklog and its note.
    View(WorklogView),
    /// Log time as yourself. Jira makes the new entry visible to the issue audience.
    Add(WorklogAdd),
    /// Change time or replace a note, preserving any observed visibility restriction.
    Update(WorklogUpdate),
    /// Delete an entry after checking its last modification time.
    Delete(WorklogExisting),
}

#[derive(Debug, Args, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct WorklogIssue {
    /// Jira issue key. Give this or --issue-url.
    #[arg(required_unless_present = "issue_url", conflicts_with = "issue_url")]
    #[serde(skip_serializing_if = "Option::is_none")]
    issue: Option<String>,
    /// Issue web URL on the configured Jira tenant.
    #[arg(long)]
    #[serde(rename = "url", skip_serializing_if = "Option::is_none")]
    issue_url: Option<String>,
    /// Require the immutable issue ID from a previous read.
    #[arg(long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_issue_id: Option<String>,
}

#[derive(Debug, Args, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct WorklogPage {
    #[command(flatten)]
    #[serde(flatten)]
    target: WorklogIssue,
    /// Request complete notes. Requires worklog.view in the same credential mode.
    #[arg(long)]
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    include_bodies: bool,
    /// Offset from nextStartAt, initially zero.
    #[arg(long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    start_at: Option<u32>,
    /// Request 1–50 entries. Defaults to 50, or 20 with notes.
    #[arg(long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    max_results: Option<u32>,
    /// Lower Jira start-time filter in Unix milliseconds.
    #[arg(long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    started_after: Option<u64>,
    /// Upper Jira start-time filter in Unix milliseconds.
    #[arg(long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    started_before: Option<u64>,
    #[arg(long, value_enum)]
    #[serde(skip)]
    output_content_format: Option<OutputContentFormatArg>,
}

#[derive(Debug, Args, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct WorklogView {
    #[command(flatten)]
    #[serde(flatten)]
    target: WorklogIssue,
    #[arg(long)]
    worklog_id: String,
    #[arg(long, value_enum)]
    #[serde(skip)]
    output_content_format: Option<OutputContentFormatArg>,
}

#[derive(Debug, Args, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct WorklogWrite {
    #[command(flatten)]
    #[serde(flatten)]
    target: WorklogIssue,
    /// Leave the remaining estimate unchanged (default) or let Jira adjust it.
    #[arg(long, value_parser = ["leave", "auto"])]
    #[serde(skip_serializing_if = "Option::is_none")]
    adjust_estimate: Option<String>,
}

#[derive(Debug, Args, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct WorklogExisting {
    #[command(flatten)]
    #[serde(flatten)]
    write: WorklogWrite,
    #[arg(long)]
    worklog_id: String,
    /// Pass updated from a fresh read. Jira can still change after this check.
    #[arg(long)]
    expected_updated: String,
}

#[derive(Debug, Args)]
struct WorklogNote {
    /// Supply the complete note. Omit it on update to keep the current note.
    #[arg(long, group = "content_source", requires = "content_format")]
    content: Option<String>,
    #[arg(long, group = "content_source", requires = "content_format", help = NORMALIZED_CONTENT_FILE_HELP)]
    content_file: Option<PathBuf>,
    #[arg(long, value_enum, requires = "content_source")]
    content_format: Option<JiraContentFormatArg>,
}

impl WorklogNote {
    fn inputs(&self, args: &impl Serialize, command: &str) -> Result<Value> {
        let mut inputs = serde_json::to_value(args)?;
        insert_jira_content_inputs(
            inputs.as_object_mut().expect("worklog write arguments"),
            self.content.as_deref(),
            self.content_file.as_deref(),
            self.content_format,
            false,
            command,
        )?;
        Ok(inputs)
    }
}

#[derive(Debug, Args, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct WorklogAdd {
    #[command(flatten)]
    #[serde(flatten)]
    write: WorklogWrite,
    /// RFC 3339 start time with offset or Z and at most millisecond precision.
    #[arg(long)]
    started: String,
    #[arg(long, value_parser = clap::value_parser!(i32).range(1..))]
    time_spent_seconds: i32,
    #[command(flatten)]
    #[serde(skip)]
    note: WorklogNote,
}

#[derive(Debug, Args, Serialize)]
#[serde(rename_all = "camelCase")]
#[command(group(clap::ArgGroup::new("change").required(true).multiple(true)
    .args(["time_spent_seconds","started","content","content_file"])))]
pub(super) struct WorklogUpdate {
    #[command(flatten)]
    #[serde(flatten)]
    existing: WorklogExisting,
    /// RFC 3339 start time with offset or Z and at most millisecond precision.
    #[arg(long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    started: Option<String>,
    #[arg(long, value_parser = clap::value_parser!(i32).range(1..))]
    #[serde(skip_serializing_if = "Option::is_none")]
    time_spent_seconds: Option<i32>,
    #[command(flatten)]
    #[serde(skip)]
    note: WorklogNote,
}

impl WorklogCommand {
    fn invocation(&self) -> Result<(&'static str, Value, Option<OutputContentFormatArg>)> {
        Ok(match self {
            Self::Add(add) => (
                "jira.worklog.add",
                add.note.inputs(add, "jira issue worklog add")?,
                None,
            ),
            Self::Update(edit) => (
                "jira.worklog.update",
                edit.note.inputs(edit, "jira issue worklog update")?,
                None,
            ),
            Self::Delete(delete) => ("jira.worklog.delete", serde_json::to_value(delete)?, None),
            Self::Search(args) => ("jira.worklog.search", args.inputs(), None),
            Self::List(page) => (
                "jira.worklog.list",
                serde_json::to_value(page)?,
                page.output_content_format,
            ),
            Self::View(view) => (
                "jira.worklog.view",
                serde_json::to_value(view)?,
                view.output_content_format,
            ),
        })
    }

    pub(super) async fn run(&self, ctx: &CliContext<'_>) -> Result<()> {
        let (action, inputs, format) = self.invocation()?;
        run_typed_invoke_value(ctx, action, inputs, format).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cli, Command, JiraCommand, JiraIssueCommand};
    use clap::Parser;
    use serde_json::json;

    fn parse(args: &[&str]) -> Result<WorklogCommand, clap::Error> {
        let args = ["agent-access", "jira", "issue", "worklog"]
            .into_iter()
            .chain(args.iter().copied());
        let Command::Jira {
            command:
                JiraCommand::Issue {
                    command: JiraIssueCommand::Worklog { command },
                },
        } = Cli::try_parse_from(args)?.command
        else {
            panic!("expected a Jira issue worklog command");
        };
        Ok(command)
    }

    #[test]
    fn worklog_writes_use_the_personal_mutation_contract() {
        let time = "2026-12-14T14:30:00Z";
        let add = parse(&[
            "add",
            "PROJ-1",
            "--started",
            time,
            "--time-spent-seconds",
            "1800",
            "--content-format",
            "plain_text",
            "--content",
            "Reviewed changes",
        ])
        .unwrap();
        assert_eq!(
            add.invocation().unwrap(),
            (
                "jira.worklog.add",
                json!({"issue":"PROJ-1","started":time,"timeSpentSeconds":1800,"contentFormat":"plain_text","content":"Reviewed changes"}),
                None
            )
        );
        let existing = [
            "PROJ-1",
            "--worklog-id",
            "701",
            "--expected-updated",
            time,
            "--expected-issue-id",
            "101",
            "--adjust-estimate",
            "auto",
        ];
        let file = tempfile::NamedTempFile::new().unwrap();
        let adf = json!({"type":"doc","version":1,"content":[{"type":"rule"}]});
        std::fs::write(file.path(), adf.to_string()).unwrap();
        let update = parse(
            &[
                &["update"][..],
                &existing,
                &[
                    "--content-format",
                    "adf",
                    "--content-file",
                    file.path().to_str().unwrap(),
                ],
            ]
            .concat(),
        )
        .unwrap();
        assert_eq!(
            update.invocation().unwrap(),
            (
                "jira.worklog.update",
                json!({"issue":"PROJ-1","expectedIssueId":"101","worklogId":"701","expectedUpdated":time,"adjustEstimate":"auto","contentFormat":"adf","content":adf}),
                None
            )
        );
        let delete = parse(&[&["delete"][..], &existing].concat()).unwrap();
        assert_eq!(
            delete.invocation().unwrap(),
            (
                "jira.worklog.delete",
                json!({"issue":"PROJ-1","expectedIssueId":"101","worklogId":"701","expectedUpdated":time,"adjustEstimate":"auto"}),
                None
            )
        );
        for (verb, extra) in [
            ("update", &[][..]),
            ("update", &["--content", "missing-format"]),
            ("update", &["--content-format", "markdown"]),
            ("update", &["--time-spent-seconds", "0"]),
            ("delete", &["--content", "forbidden"]),
            ("delete", &["--output-content-format", "adf"]),
        ] {
            assert!(parse(&[&[verb][..], &existing, extra].concat()).is_err());
        }
        assert!(parse(&["delete", "PROJ-1", "--worklog-id", "701"]).is_err());
        assert!(parse(&["add", "PROJ-1", "--started", time]).is_err());
    }

    #[test]
    fn worklog_search_sends_jql_and_explicit_page_options() {
        let query = "worklogDate >= startOfWeek()";
        assert_eq!(
            parse(&["search", "--jql", query])
                .unwrap()
                .invocation()
                .unwrap(),
            (
                "jira.worklog.search",
                json!({"query":{"type":"jql","value":query}}),
                None
            )
        );
        let page = parse(&[
            "search",
            "--jql",
            query,
            "--project",
            "OPS",
            "--project",
            "PROJ",
            "--max-results",
            "7",
            "--next-page-token",
            "opaque",
        ])
        .unwrap();
        assert_eq!(
            page.invocation().unwrap(),
            (
                "jira.worklog.search",
                json!({
                    "query":{"type":"jql","value":query},
                    "projects":["OPS","PROJ"], "maxResults":7, "nextPageToken":"opaque"
                }),
                None
            )
        );
        assert!(parse(&["search"]).is_err());
        assert!(parse(&["search", "--text", "example"]).is_err());
        assert!(parse(&["search", "--jql", query, "--fields", "summary"]).is_err());
    }

    #[test]
    fn worklog_read_commands_preserve_locators_and_page_filters() {
        let minimal = parse(&["list", "PROJ-1"]).unwrap();
        assert_eq!(
            minimal.invocation().unwrap(),
            ("jira.worklog.list", json!({"issue":"PROJ-1"}), None)
        );
        let filtered = parse(&[
            "list",
            "PROJ-1",
            "--include-bodies",
            "--start-at",
            "4",
            "--max-results",
            "12",
            "--started-after",
            "1796601599999",
            "--started-before",
            "1797206400001",
            "--output-content-format",
            "markdown",
        ])
        .unwrap();
        assert_eq!(
            filtered.invocation().unwrap(),
            (
                "jira.worklog.list",
                json!({"issue":"PROJ-1","includeBodies":true,"startAt":4,"maxResults":12,"startedAfter":1796601599999u64,"startedBefore":1797206400001u64}),
                Some(OutputContentFormatArg::Markdown)
            )
        );
        let url = "https://example.atlassian.net/browse/PROJ-2";
        let item = parse(&[
            "view",
            "--issue-url",
            url,
            "--worklog-id",
            "301",
            "--expected-issue-id",
            "42",
            "--output-content-format",
            "adf",
        ])
        .unwrap();
        assert_eq!(
            item.invocation().unwrap(),
            (
                "jira.worklog.view",
                json!({"url":url,"worklogId":"301","expectedIssueId":"42"}),
                Some(OutputContentFormatArg::Adf)
            )
        );
        for args in [
            &["list"][..],
            &["view", "PROJ-1"],
            &["list", "PROJ-1", "--issue-url", url],
        ] {
            assert!(parse(args).is_err());
        }
    }
}
