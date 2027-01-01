//! Output schemas composed from catalog actions. One composition serves both
//! MCP transports, action details, OpenAPI responses and the test-support
//! runtime check. It reads only [`ApiActionSpec`], so the stdio adapter
//! composes from the catalog JSON exactly as HTTP MCP composes from its
//! runtime catalog. These composers are unconditional; the MCP registry calls
//! them only for a connection whose [`crate::mcp::OutputSchemas`] selection
//! advertises them.
//!
//! The result payload is a union of selected-content success, provider error
//! results before or after allowed-result presentation, and shared failures.
//! Each MCP projection wraps that payload in its actual delivery shapes.
//! Nothing composed here contains a `$ref`.
use crate::ApiActionSpec;
use crate::mcp::{HelperKind, ProjectionMode};
use agent_access_provider::presentation::{OUTPUT_CONTENT_FORMATS, inject_selected_content_schema};
use agent_access_provider::{
    ActionIo, shared_failure_result_schema, with_shared_failure_properties,
};
use serde_json::{Value, json};

/// The largest composed MCP `outputSchema` of one tool, in compact JSON bytes.
pub const MAX_OUTPUT_SCHEMA_BYTES: usize = 16_384;

/// The union every `result` of `action` follows, or `None` when the action
/// declares no result schemas.
pub fn result_payload_schema(action: &ApiActionSpec) -> Option<Value> {
    let schemas = action.result_schemas.as_ref()?;
    let present = |schema: &Value| {
        let mut schema = schema.clone();
        for field in &action.body_fields {
            // Descriptor validation proves success paths. Provider errors can
            // omit success-only body owners and fields. A preference response
            // may use a newly enabled native format after client discovery,
            // so the schema covers all concrete format/value pairings.
            let _ = inject_selected_content_schema(&mut schema, field, OUTPUT_CONTENT_FORMATS);
        }
        schema
    };
    let mut branches = vec![present(&schemas.success)];
    if let Some(error) = &schemas.error {
        // Denials, ordinary errors and mutation receipts retain native fields.
        // Allow-with-result errors without a receipt undergo presentation.
        let raw = with_shared_failure_properties(error);
        let selected = with_shared_failure_properties(&present(error));
        branches.push(raw.clone());
        if selected != raw {
            branches.push(selected);
        }
    }
    branches.push(shared_failure_result_schema());
    Some(json!({
        "description": "The action payload on allow; retry, receipt or execution details on failure.",
        "anyOf": branches
    }))
}

fn string() -> Value {
    json!({"type": "string"})
}

fn strings() -> Value {
    json!({"type": "array", "items": {"type": "string"}})
}

const DECISIONS: [&str; 3] = ["allow", "deny", "error"];

/// The Broker invocation envelope with `result` typed as `result`.
pub fn envelope_schema(result: Value) -> Value {
    json!({
        "type": "object",
        "description": "Broker response. Check decision and error before using result; on allow, result holds the action payload.",
        "properties": {
            "agentRequestId": string(),
            "brokerRequestId": string(),
            "decision": {"type": "string", "enum": DECISIONS},
            "service": string(),
            "action": string(),
            "resourceScopes": {"type": "object", "additionalProperties": strings()},
            "reasonCode": string(),
            "reason": string(),
            "result": result,
            "error": {"type": "object", "properties": {"message": string()}, "required": ["message"]}
        },
        "required": ["agentRequestId", "brokerRequestId", "decision", "service", "action", "resourceScopes"]
    })
}

/// An HTTP MCP tool, admission or delivery failure that carries no action
/// result. Only the fields an agent acts on are typed; the object is open.
fn http_failure_schema() -> Value {
    json!({
        "type": "object",
        "description": "Tool or delivery failure without the action result; never repeat an operation only to recover its output.",
        "properties": {
            "error": {"type": "object", "properties": {"code": string(), "message": string()}, "required": ["message"]},
            "agentRequestId": string(),
            "brokerRequestId": string(),
            "service": string(),
            "action": string(),
            "status": {"type":"integer"},
            "resultAvailable": {"type":"boolean"},
            "brokerOutcome": {"type": "object", "properties": {
                "status": {"type":"integer"},
                "decision": {"type": "string", "enum": DECISIONS},
                "reasonCode": {"type":["string","null"]},
                "mutationStatus": string()
            }},
            "execution": {"type": "object", "properties": {
                "dispatched": {"type":"boolean"},
                "completion": {"type": "string", "enum": ["completed", "unknown", "not_started"]}
            }},
            "retrySafe": {"type": "boolean"}
        },
        "required": ["error"]
    })
}

/// A stdio error generated before dispatch or while reading a response.
fn local_error_schema() -> Value {
    json!({"type":"object", "properties": {
        "error":{"type":"object","properties":{"message":string()},"required":["message"]}
    }, "required":["error"]})
}

fn output_file_schema() -> Value {
    json!({"type":"object", "properties": {
        "status": {"type":"string","enum":["succeeded","failed"]},
        "path":string(), "size":{"type":"integer"}, "sha256":string(),
        "contentType":string(), "sensitive":{"type":"boolean"},
        "destinationReplaced":{"type":"boolean"}, "error":string()
    },"required":["status","path"]})
}

/// A local save receipt. Downloads preserve the metadata envelope as well.
fn file_receipt_schema(download_result: Option<Value>) -> Value {
    let mut properties = json!({
        "agentRequestId":string(), "brokerRequestId":string(),
        "service":string(), "action":string(),
        "decision":{"type":"string","enum":DECISIONS},
        "reasonCode":string(),
        "operationStatus":{"type":"string","enum":["succeeded","applied_unverified","not_applied","unknown"]},
        "mutationStatus":string(), "retrySafe":{"type":"boolean"},
        "verificationStage":string(), "safeLocators":{"type":"object"},
        "message":string(), "output":output_file_schema(), "metadataOutput":output_file_schema()
    });
    let description = match download_result {
        Some(result) => {
            properties.as_object_mut().unwrap().extend(
                envelope_schema(result)["properties"]
                    .as_object()
                    .unwrap()
                    .clone(),
            );
            "Local download receipt; result holds the download metadata."
        }
        None => "Local file receipt; output describes the saved response or failed save.",
    };
    json!({"type":"object", "description":description, "properties":properties,
        "required":["operationStatus"]})
}

fn branches(branches: Vec<Value>) -> Value {
    json!({"type": "object", "anyOf": branches})
}

/// The MCP `outputSchema` of `action` on the `mode` transport, or `None`
/// when the action declares no result schemas or `mode` does not serve it.
pub fn action_output_schema(action: &ApiActionSpec, mode: ProjectionMode) -> Option<Value> {
    if !crate::mcp::action_eligible(action, mode) {
        return None;
    }
    let payload = result_payload_schema(action)?;
    Some(match (mode, &action.io) {
        (ProjectionMode::Http, _) => {
            branches(vec![envelope_schema(payload), http_failure_schema()])
        }
        (ProjectionMode::Stdio, ActionIo::RawDownload { .. }) => branches(vec![
            file_receipt_schema(Some(payload.clone())),
            envelope_schema(payload),
            local_error_schema(),
        ]),
        (ProjectionMode::Stdio, _) => branches(vec![
            envelope_schema(payload),
            file_receipt_schema(None),
            local_error_schema(),
        ]),
    })
}

fn availability_schema() -> Value {
    json!({"type": "object", "properties": {
        "state": {"type": "string", "enum": ["available", "partial", "unavailable", "unknown"]},
        "requirements": {"type": "array", "items": {"type": "object", "properties": {
            "reason": string(),
            "credentialMode": string(),
            "resolution": {"type": "string", "enum": ["user", "administrator"]}
        }, "required": ["reason", "credentialMode", "resolution"]}},
        "message": string()
    }, "required": ["state", "requirements", "message"]})
}

const CREDENTIAL_STATES: [&str; 4] = ["available", "unavailable", "unknown", "setup_required"];
const EXPIRATIONS: [&str; 7] = [
    "unknown",
    "never",
    "scheduled",
    "expiring_soon",
    "expired",
    "managed",
    "not_applicable",
];

fn nullable_date() -> Value {
    json!({"type":["string","null"], "format":"date-time"})
}

fn personal_credential_schema() -> Value {
    json!({"type":"object","additionalProperties":false,"properties":{
        "kind":{"type":"string","enum":["token","oauth"]},
        "state":{"type":"string","enum":CREDENTIAL_STATES},
        "expiration":{"type":"string","enum":EXPIRATIONS},
        "expiresAt":nullable_date()
    }, "required":["kind","state","expiration","expiresAt"]})
}

/// Shared by the identity endpoint and the caller-only MCP projection.
pub(crate) fn access_summary_schema(caller_only: bool) -> Value {
    use crate::access::{MAX_ITEMS, MAX_OWNER_NOTICES, MAX_SERVICES};
    let count = json!({"type":"integer","minimum":0});
    let counts = |keys: &[&str]| {
        let properties: serde_json::Map<_, _> = keys
            .iter()
            .map(|&key| (key.to_owned(), count.clone()))
            .collect();
        json!({"type":"object","additionalProperties":false,"properties":properties,"required":keys})
    };
    let service = json!({"type":"string","minLength":1,"maxLength":128});
    let services =
        json!({"type":"array","items":service,"maxItems":MAX_SERVICES,"uniqueItems":true});
    let mut credential = personal_credential_schema();
    credential["properties"]["services"] = services.clone();
    credential["properties"]["services"]["minItems"] = json!(1);
    credential["properties"]["servicesTruncated"] = json!({"type":"boolean"});
    credential["required"]
        .as_array_mut()
        .unwrap()
        .extend([json!("services"), json!("servicesTruncated")]);
    let mut authentication = vec!["agent_token", "application_token", "attested", "other"];
    let mut codes = vec![
        "credential_expiring",
        "credential_expired",
        "credential_invalid",
        "agent_token_expiring",
        "application_renewal_due",
        "application_renewal_lapsed",
        "reconnect_required",
        "sign_in_required",
    ];
    let caller_authentication = authentication.clone();
    let caller_codes = codes.clone();
    let caller_href =
        json!({"type":"string","enum":["/ui/credentials","/ui/account","/ui/tokens"]});
    let (scope, limit, href) = if caller_only {
        (
            json!({"type":"string","const":"caller"}),
            MAX_ITEMS,
            caller_href.clone(),
        )
    } else {
        authentication.push("browser_session");
        codes.extend(["access_key_expiring", "key_type_expiring"]);
        (
            json!({"type":"string","enum":["account","caller"]}),
            MAX_OWNER_NOTICES,
            json!({"type":"string","pattern":"^/ui/(credentials|account|keys|tokens)([?#][a-zA-Z0-9_%=.+~-]+)?$","maxLength":512}),
        )
    };
    let notice = json!({"type":"object","additionalProperties":false,"properties":{
        "id":{"type":"string","pattern":"^n_[A-Za-z0-9_-]{12,96}$"},
        "code":{"type":"string","enum":codes},
        "severity":{"type":"string","enum":["warning","error"]},
        "message":{"type":"string","minLength":1,"maxLength":384},
        "deadline":nullable_date(),
        "services":services,
        "servicesTruncated":{"type":"boolean"},
        "action":{"type":["object","null"],"additionalProperties":false,"properties":{
            "label":{"type":"string","minLength":1,"maxLength":60},"href":href},
            "required":["label","href"]}
    },"required":["id","code","severity","message","deadline","services","servicesTruncated","action"]});
    let mut schema = json!({"type":"object","additionalProperties":false,"properties":{
        "asOf":{"type":"string","format":"date-time"},
        "nextChangeAt":nullable_date(),
        "status":{"type":"string","enum":["complete","partial","unavailable"]},
        "incompleteSources":{"type":"array","maxItems":7,"uniqueItems":true,"items":{"type":"string","enum":[
            "context","authentication","credentials","agent_tokens","access_keys","applications","membership"
        ]}},
        "scope":scope,
        "service":service,
        "profile":{"type":"object","additionalProperties":false,"properties":{
            "principal":{"type":"string","minLength":1,"maxLength":256},
            "authentication":{"type":"string","enum":authentication},
            "readOnly":{"type":["boolean","null"]},
            "expiresAt":nullable_date(),
            "refreshIdleDeadline":{"type":"string","format":"date-time"}
        },"required":["principal","authentication","readOnly","expiresAt"]},
        "credentialSummary":{"type":"object","additionalProperties":false,"properties":{
            "total":count,
            "availability":counts(&CREDENTIAL_STATES),
            "expiration":counts(&EXPIRATIONS)
        },"required":["total","availability","expiration"]},
        "credentials":{"type":"array","items":credential,"maxItems":MAX_ITEMS},
        "notificationCount":count,
        "notifications":{"type":"array","items":notice,"maxItems":limit}
    },"required":["asOf","nextChangeAt","status","incompleteSources","scope","profile",
        "credentialSummary","credentials","notificationCount","notifications"]});
    if !caller_only {
        schema["if"] = json!({"properties":{"scope":{"const":"caller"}}});
        schema["then"] = json!({"properties":{
            "profile":{"properties":{"authentication":{"enum":caller_authentication}}},
            "notifications":{"maxItems":MAX_ITEMS,"items":{"properties":{
                "code":{"enum":caller_codes},
                "action":{"properties":{"href":caller_href}}
            }}}
        }});
        schema["else"] = json!({"properties":{
            "service":false,
            "profile":{"properties":{"authentication":{"const":"browser_session"}}}
        }});
    }
    schema
}

fn action_capabilities_properties() -> Value {
    json!({
        "action": string(),
        "readOnly": {"type": "boolean"},
        "description": string(),
        "documentation": {"type": "object", "description": "Extended usage guidance."},
        "requiredScopeTypes": strings(),
        "listingOf": string(),
        "companionReadActions": strings(),
        "supplementalTo": string(),
        "credentialModes": strings(),
        "lookupRequired": {"type": "boolean"},
        "upstreamResourceOwnership": string(),
        "inputSchema": {"type": "object", "description": "JSON Schema of the action inputs."}
    })
}

/// The success object of one discovery helper.
pub fn helper_result_schema(helper: HelperKind) -> Value {
    match helper {
        HelperKind::BrokerWhoami => access_summary_schema(true),
        HelperKind::ServicesList => json!({"type": "object", "properties": {
            "services": {"type": "array", "items": {"type": "object", "properties": {
                "service": string(),
                "displayName": string(),
                "surface": string(),
                "actions": strings(),
                "availability": availability_schema(),
                "personalCredential": personal_credential_schema()
            }, "required": ["service", "displayName", "surface", "actions", "availability"]}}
        }, "required": ["services"]}),
        HelperKind::ResourceAccessDescribe => json!({"type": "object", "properties": {
            "service": string(),
            "executionContext": string(),
            "availability": availability_schema(),
            "coverageSemantics": {"type": "string", "enum": ["single_target"]},
            "access": {"type": "array", "items": {"type": "object", "properties": {
                "scope": {"type": "string", "enum": ["resource", "unscoped", "location"]},
                "action": string(),
                "supplementalTo": string(),
                "projectionStatus": {"type":"string", "enum":["complete","too_complex"]},
                "reasonCode": {"type":"string", "const":"resource_access_too_complex"},
                "resourceType": string(),
                "resourceTypes": strings(),
                "domain": string(),
                "containmentVerification": {"type":"string", "const":"at_invocation"},
                "enforcement": {"type": "string", "enum": ["request", "results", "command"]},
                "coverage": {"type": "array", "items": {"type": "object", "properties": {
                    "selector": {"type": "object", "properties": {
                        "kind": {"type": "string", "enum": ["exact", "namespace", "all", "subtree"]},
                        "value": string()
                    }, "required": ["kind"]},
                    "inputs": {"type": "object"},
                    "resourceType": string(),
                    "conditional": {"type":"boolean"},
                    "restricted": {"type": "boolean"}
                }, "required": ["selector", "restricted"]}}
            }, "required": ["scope", "action"]}},
            "registeredResources": {"type": "object", "properties": {
                "source": {"type": "string", "enum": ["broker_configuration"]},
                "items": {"type": "array", "items": {"type": "object", "properties": {
                    "id": string(),
                    "type": string(),
                    "value": string(),
                    "displayName": string(),
                    "inputs": {"type": "object"}
                }, "required": ["id", "type", "value"]}},
                "nextCursor": {"type": ["string", "null"]}
            }, "required": ["source", "items", "nextCursor"]},
            "liveListings": {"type": "array", "items": {"type": "object", "properties": {
                "service": string(),
                "action": string(),
                "resourceType": string()
            }, "required": ["service", "action", "resourceType"]}}
        }, "required": ["service", "executionContext", "availability", "coverageSemantics", "access", "registeredResources"]}),
        HelperKind::ActionsList => json!({"type": "object", "properties": {
            "service": string(),
            "resource": string(),
            "actions": strings()
        }, "required": ["service", "actions"]}),
        HelperKind::ActionsDescribe => {
            let mut properties = action_capabilities_properties();
            let extra = json!({
                "service": string(),
                "sensitiveInputPointers": strings(),
                "sensitiveOutputPointers": strings(),
                "io": {"type": "object", "description": "Input and output kind: json, multipart_upload with its plan, or raw_download with its metadata header."},
                "responseKind": string(),
                "exitPolicy": string(),
                "outputContentFormats": strings(),
                "nativeOutputContentFormat": string(),
                "defaultOutputContentFormat": string(),
                "bodyFields": {"type":"array", "items":{"type":"object", "properties":{
                    "ownerPath":string(), "field":string(), "optional":{"type":"boolean"},
                    "nullable":{"type":"boolean"}, "optionalOwnerPrefixes":strings(),
                    "nullableOwnerPrefixes":strings(), "ownerEquals":{"type":"object","additionalProperties":string()}
                },"required":["ownerPath","field","optional","nullable","optionalOwnerPrefixes","nullableOwnerPrefixes"]}},
                "resultSchemas": {
                    "type": "object",
                    "description": "Provider payload schemas; present when this connection has no tool for the action.",
                    "properties": {"success": {"type": "object"}, "error": {"type": "object"}},
                    "required": ["success"]
                },
                "mcpTool": {"type": "object", "properties": {
                    "name": string(),
                    "inputSchema": {"type": "object"},
                    "outputSchema": {"type": "object"}
                }, "required": ["name", "inputSchema"]},
                "mcpToolUnavailable": {"type": "string", "enum": ["name_conflict", "name_too_long", "reserved_name"]}
            });
            properties
                .as_object_mut()
                .expect("static properties")
                .extend(extra.as_object().expect("static properties").clone());
            json!({"type": "object", "properties": properties, "required": [
                "service", "action", "readOnly", "description", "requiredScopeTypes",
                "credentialModes", "inputSchema", "io", "responseKind", "exitPolicy"
            ]})
        }
        HelperKind::ServicesDescribe => json!({"type": "object", "properties": {
            "service": string(),
            "displayName": string(),
            "surface": string(),
            "gatewayKind": string(),
            "brokerHosts": strings(),
            "credentialVerificationInputs": strings(),
            "credentialVerificationSupported": {"type": "boolean"},
            "scopeTypes": strings(),
            "resourceScopes": {"type":"object", "additionalProperties":{"anyOf":[
                {"type":"object","properties":{
                    "matching":{"type":"string","const":"scalar"},
                    "resourceType":string(),"selectors":strings()
                },"required":["matching","resourceType","selectors"]},
                {"type":"object","properties":{
                    "matching":{"type":"string","const":"containment"},
                    "domain":string(),"selectorsByType":{"type":"object","additionalProperties":strings()},
                    "containerTypes":strings(),"targetKinds":strings(),"ancestorKinds":strings(),
                    "effects":{"type":"array","items":{"type":"string","enum":["content","child_placement","subtree_impact"]}}
                },"required":["matching","domain","selectorsByType","containerTypes","targetKinds","ancestorKinds","effects"]}
            ]}},
            "actions": {"type": "array", "items": {
                "type": "object",
                "properties": action_capabilities_properties(),
                "required": ["action", "readOnly", "description", "requiredScopeTypes", "credentialModes", "inputSchema"]
            }},
            "availability": availability_schema(),
            "personalCredential": personal_credential_schema(),
            "scopedMcpReady": {"type": "boolean"},
            "limits": {"type": "object", "description": "The caller's live invocation limits; absent for anonymous callers."}
        }, "required": ["service", "displayName", "surface", "credentialVerificationSupported", "scopeTypes", "actions", "availability"]}),
    }
}

/// The MCP `outputSchema` of a discovery helper on the `mode` transport.
pub fn helper_output_schema(helper: HelperKind, mode: ProjectionMode) -> Value {
    let mut helper_schema = helper_result_schema(helper);
    helper_schema["description"] = json!("Discovery result.");
    match mode {
        ProjectionMode::Http => branches(vec![helper_schema, http_failure_schema()]),
        // A refused discovery read is a Broker error envelope; its result
        // is never an action payload, so it stays an open object here.
        ProjectionMode::Stdio => branches(vec![
            helper_schema,
            file_receipt_schema(None),
            envelope_schema(json!({"type": "object"})),
            local_error_schema(),
        ]),
    }
}

#[cfg(test)]
mod tests;
