//! Directory lists use a single snapshot and a single evidence cutoff per list.
//! Aggregate each child collection separately to avoid multiplying memberships
//! by issuance contexts or by the number of matching external bindings.

use super::*;

// Like the point lookups, include disabled groups and principals. These are
// administrative records. Policy evaluation filters inactive memberships.
fn effective_memberships(directory_on: bool) -> String {
    let contributions = microsoft_contributions(directory_on);
    format!(
        "effective AS (
           SELECT principal_id, group_id FROM principal_groups
           UNION
           SELECT principal_id, group_id FROM ({contributions}) AS microsoft
         )"
    )
}

pub(super) async fn principals(
    conn: &Session,
    directory_on: bool,
) -> Result<Vec<PrincipalRecord>, ManagedStoreError> {
    let resolved_at = normalized_now_string();
    let effective = effective_memberships(directory_on);
    // Each method and the pending enrollment are unique per principal.
    // Project just their public status and pending match, never credentials.
    let enrollment = microsoft_enrollments::PROJECTION;
    let sql = format!(
        "WITH {effective},
         memberships AS (
           SELECT principal_id, array_agg(group_id ORDER BY group_id) AS groups
           FROM effective GROUP BY principal_id
         ),
         issuance AS (
           SELECT principal_id, array_agg(execution_context ORDER BY execution_context) AS contexts
           FROM principal_agent_token_issuance_contexts GROUP BY principal_id
         )
         SELECT p.principal_id, p.kind, p.display_name, p.email, p.external_subject, p.status,
                p.created_at, p.updated_at, p.disabled_at, p.created_by, p.role,
                p.self_service_enabled, p.agent_token_issuance,
                COALESCE(i.contexts, ARRAY[]::text[]), COALESCE(m.groups, ARRAY[]::text[]),
                l.status, o.status, e.enrollment_id IS NOT NULL, e.*
         FROM principals p
         LEFT JOIN issuance i USING (principal_id)
         LEFT JOIN memberships m USING (principal_id)
         LEFT JOIN principal_login_methods l ON l.principal_id = p.principal_id AND l.method='local_password'
         LEFT JOIN principal_login_methods o ON o.principal_id = p.principal_id
              AND o.method='oidc' AND o.external_provider='microsoft'
         LEFT JOIN ({enrollment}) e ON e.principal_id = p.principal_id
         ORDER BY p.principal_id"
    );
    let rows = conn.records(&sql, bind![resolved_at, directory_on]).await?;
    let mut principals = Vec::with_capacity(rows.len());
    for row in rows {
        let mut principal = principal_from_row(&row)?;
        principal.agent_token_issuance = PrincipalAgentTokenIssuanceSetting::new(
            principal.agent_token_issuance.mode,
            row.get(13)?,
        )
        .map_err(|_| agent_token_issuance::invalid_stored_policy())?;
        principal.groups = row.get(14)?;
        principal.sign_in_methods = SignInMethods {
            local_password: sign_in_status(row.get::<Option<String>>(15)?.as_deref())?,
            microsoft: sign_in_status(row.get::<Option<String>>(16)?.as_deref())?,
        };
        if row.get(17)? {
            principal.microsoft_enrollment = Some(microsoft_enrollments::from_row(&row, 18)?);
        }
        principals.push(principal);
    }
    Ok(principals)
}

pub(super) async fn groups(
    conn: &Session,
    directory_on: bool,
) -> Result<Vec<GroupRecord>, ManagedStoreError> {
    let resolved_at = normalized_now_string();
    let effective = effective_memberships(directory_on);
    let sql = format!(
        "WITH {effective},
         counts AS (
           SELECT group_id, COUNT(*) AS member_count FROM effective GROUP BY group_id
         ),
         issuance AS (
           SELECT group_id, array_agg(execution_context ORDER BY execution_context) AS contexts
           FROM group_agent_token_issuance_contexts GROUP BY group_id
         )
         SELECT g.group_id, g.display_name, g.description, g.status, g.created_at,
                g.created_by, g.updated_at, g.updated_by, g.disabled_at,
                COALESCE(c.member_count, 0), g.auto_enroll_new_microsoft_users,
                g.agent_token_issuance, COALESCE(i.contexts, ARRAY[]::text[])
         FROM groups g
         LEFT JOIN counts c USING (group_id)
         LEFT JOIN issuance i USING (group_id)
         ORDER BY g.group_id"
    );
    let rows = conn.records(&sql, bind![resolved_at, directory_on]).await?;
    let mut groups = Vec::with_capacity(rows.len());
    for row in rows {
        let mut group = group_from_row(&row)?;
        group.agent_token_issuance =
            GroupAgentTokenIssuanceSetting::new(group.agent_token_issuance.mode, row.get(12)?)
                .map_err(|_| agent_token_issuance::invalid_stored_policy())?;
        groups.push(group);
    }
    Ok(groups)
}

pub(super) async fn group_members(
    conn: &Session,
    directory_on: bool,
    group_id: &str,
) -> Result<Vec<GroupMemberRecord>, ManagedStoreError> {
    use std::collections::btree_map::Entry;

    let resolved_at = normalized_now_string();
    let contributions = microsoft_contributions(directory_on);
    // The two summary minima are independent. Keep the individual evidence
    // rows alongside them, including every current binding in binding order.
    let sql = format!(
        "WITH contributions AS (
           SELECT principal_id, created_at, created_by,
                  NULL::text AS binding_id, NULL::text AS external_group_id, NULL::text AS valid_until
           FROM principal_groups WHERE group_id = $3
           UNION ALL
           SELECT principal_id, observed_at, 'oidc-microsoft',
                  binding_id, external_group_id, valid_until
           FROM ({contributions}) AS microsoft WHERE group_id = $3
         )
         SELECT p.principal_id, p.kind, p.display_name, p.email, p.status,
                MIN(c.created_at) OVER member, MIN(c.created_by) OVER member,
                c.binding_id, c.external_group_id, c.created_at, c.valid_until, c.created_by
         FROM contributions c JOIN principals p USING (principal_id)
         WINDOW member AS (PARTITION BY p.principal_id)
         ORDER BY p.principal_id, c.binding_id"
    );
    let rows = conn
        .records(&sql, bind![resolved_at, directory_on, group_id])
        .await?;
    let mut members = BTreeMap::new();
    for row in rows {
        let principal_id: String = row.get(0)?;
        let (_, evidence) = match members.entry(principal_id.clone()) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert((
                GroupMemberRecord {
                    principal_id,
                    kind: Some(row.get(1)?),
                    display_name: row.get(2)?,
                    email: row.get(3)?,
                    status: Some(row.get(4)?),
                    created_at: row.get(5)?,
                    created_by: row.get(6)?,
                    membership: None,
                },
                MembershipContributions::default(),
            )),
        };
        if let Some(binding_id) = row.get::<Option<String>>(7)? {
            evidence
                .microsoft
                .push(microsoft_contribution(&row, binding_id, 8)?);
        } else {
            evidence.local = Some(LocalMembershipContributionRecord {
                added_at: row.get(9)?,
                added_by: row.get(11)?,
            });
        }
    }
    Ok(members
        .into_values()
        .map(|(mut member, evidence)| {
            member.membership = Some(evidence.membership(group_id.to_owned()));
            member
        })
        .collect())
}

#[cfg(test)]
mod tests;
