use super::{CliContext, run_invoke_value};
use anyhow::Result;
use clap::{Args, Subcommand};
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Subcommand)]
pub(super) enum WatcherCommand {
    /// Find users who can view the issue.
    Candidate {
        #[command(subcommand)]
        command: CandidateCommand,
    },
    /// List the watchers visible to the executing account.
    List(WatcherPage),
    /// Add watchers in the order supplied.
    Add(WatcherAccounts),
    /// Remove watchers in the order supplied.
    Remove(WatcherAccounts),
}

#[derive(Debug, Subcommand)]
pub(super) enum CandidateCommand {
    /// Search for watcher candidates by name or email prefix.
    Search {
        #[command(flatten)]
        page: WatcherPage,
        #[arg(long)]
        query: String,
    },
}

#[derive(Debug, Args, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct WatcherPage {
    /// Jira issue key.
    issue: String,
    /// Confirm the immutable issue ID.
    #[arg(long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_issue_id: Option<String>,
    #[arg(long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    start_at: Option<u32>,
    #[arg(long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    max_results: Option<u32>,
}

#[derive(Debug, Args, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct WatcherAccounts {
    /// Jira issue key.
    issue: String,
    /// Confirm the immutable issue ID.
    #[arg(long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_issue_id: Option<String>,
    /// Jira account ID. Repeat for up to ten distinct accounts.
    #[arg(long = "account-id", value_name = "ACCOUNT_ID", required = true)]
    account_ids: Vec<String>,
}

impl WatcherCommand {
    fn invocation(&self) -> Result<(&'static str, Value)> {
        Ok(match self {
            Self::Candidate {
                command: CandidateCommand::Search { page, query },
            } => {
                let mut inputs = serde_json::to_value(page)?;
                inputs["query"] = Value::String(query.clone());
                ("jira.issue.watcher.candidate.search", inputs)
            }
            Self::List(page) => ("jira.issue.watcher.list", serde_json::to_value(page)?),
            Self::Add(accounts) => ("jira.issue.watcher.add", serde_json::to_value(accounts)?),
            Self::Remove(accounts) => {
                ("jira.issue.watcher.remove", serde_json::to_value(accounts)?)
            }
        })
    }

    pub(super) async fn run(&self, ctx: &CliContext<'_>) -> Result<()> {
        let (action, inputs) = self.invocation()?;
        run_invoke_value(ctx, action, inputs).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cli, Command, JiraCommand, JiraIssueCommand};
    use clap::Parser;
    use serde_json::json;

    #[test]
    fn watcher_commands_send_canonical_inputs() {
        for (args, action, inputs) in [
            (
                vec![
                    "candidate",
                    "search",
                    "PROJ-1",
                    "--query",
                    "Sam",
                    "--start-at",
                    "25",
                    "--max-results",
                    "5",
                ],
                "jira.issue.watcher.candidate.search",
                json!({"issue":"PROJ-1", "query":"Sam", "startAt":25, "maxResults":5}),
            ),
            (
                vec!["list", "PROJ-1", "--expected-issue-id", "10042"],
                "jira.issue.watcher.list",
                json!({"issue":"PROJ-1", "expectedIssueId":"10042"}),
            ),
            (
                vec![
                    "add",
                    "PROJ-1",
                    "--account-id",
                    "second",
                    "--account-id",
                    "first",
                ],
                "jira.issue.watcher.add",
                json!({"issue":"PROJ-1", "accountIds":["second","first"]}),
            ),
            (
                vec![
                    "remove",
                    "PROJ-1",
                    "--account-id",
                    "one",
                    "--expected-issue-id",
                    "10042",
                ],
                "jira.issue.watcher.remove",
                json!({"issue":"PROJ-1", "accountIds":["one"], "expectedIssueId":"10042"}),
            ),
        ] {
            let cli = Cli::try_parse_from(
                ["agent-access", "jira", "issue", "watcher"]
                    .into_iter()
                    .chain(args),
            )
            .unwrap();
            let Command::Jira {
                command:
                    JiraCommand::Issue {
                        command: JiraIssueCommand::Watcher { command },
                    },
            } = cli.command
            else {
                panic!("expected a Jira issue watcher command");
            };
            assert_eq!(command.invocation().unwrap(), (action, inputs));
        }

        let missing =
            Cli::try_parse_from(["agent-access", "jira", "issue", "watcher", "add", "PROJ-1"])
                .unwrap_err();
        assert_eq!(
            missing.kind(),
            clap::error::ErrorKind::MissingRequiredArgument
        );
    }
}
