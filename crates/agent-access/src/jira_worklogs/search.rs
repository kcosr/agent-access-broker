use clap::Args;
use serde_json::{Value, json};

#[derive(Debug, Args)]
pub(crate) struct Search {
    /// Filter on worklogDate, worklogAuthor or worklogComment. No ORDER BY.
    /// Quote account IDs or use worklogAuthor = currentUser() with per-user access.
    #[arg(long)]
    jql: String,
    /// Narrow access to this Jira project key. Repeat for multiple projects.
    #[arg(long = "project", value_name = "PROJECT")]
    projects: Vec<String>,
    /// Request up to this many issues, subject to Broker limits.
    #[arg(long)]
    max_results: Option<u32>,
    /// Continue the previous page with the same query, projects and page size.
    #[arg(long)]
    next_page_token: Option<String>,
}

impl Search {
    pub(super) fn inputs(&self) -> Value {
        let mut inputs = json!({"query": {"type": "jql", "value": self.jql}});
        if !self.projects.is_empty() {
            inputs["projects"] = json!(self.projects);
        }
        if let Some(size) = self.max_results {
            inputs["maxResults"] = json!(size);
        }
        if let Some(token) = &self.next_page_token {
            inputs["nextPageToken"] = json!(token);
        }
        inputs
    }
}
