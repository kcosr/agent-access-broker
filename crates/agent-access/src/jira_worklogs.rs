use super::{CliContext, OutputContentFormatArg, run_typed_invoke_value};
use anyhow::Result;
use clap::{Args, Subcommand};
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Subcommand)]
pub(super) enum WorklogCommand {
    /// List one page of worklogs in creation order.
    List(WorklogPage),
    /// Read a worklog and its note.
    View(WorklogView),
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

impl WorklogCommand {
    fn invocation(&self) -> Result<(&'static str, Value, Option<OutputContentFormatArg>)> {
        Ok(match self {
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
