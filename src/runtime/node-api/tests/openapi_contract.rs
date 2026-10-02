use std::collections::{BTreeMap, BTreeSet};

const OPENAPI_CONTRACT: &str = include_str!("../../../../api/openapi.yaml");
const RESOLVED_RECEIPT_SET_SCHEMA: &str =
    include_str!("../../../../api/resolved-receipt-set.schema.json");

fn indentation(line: &str) -> usize {
    line.bytes().take_while(|byte| *byte == b' ').count()
}

fn response_status(line: &str) -> Option<&str> {
    let value = line.trim().strip_prefix('\'')?;
    let (status, suffix) = value.split_once('\'')?;
    (status.len() == 3
        && status.bytes().all(|byte| byte.is_ascii_digit())
        && suffix.trim_start().starts_with(':'))
    .then_some(status)
}

fn operation_statuses() -> BTreeMap<String, BTreeSet<String>> {
    let mut result = BTreeMap::new();
    let mut path = None::<String>;
    let mut method = None::<String>;
    let mut in_responses = false;

    for line in OPENAPI_CONTRACT.lines() {
        let indent = indentation(line);
        let trimmed = line.trim();
        if indent == 2 && trimmed.starts_with('/') && trimmed.ends_with(':') {
            path = Some(trimmed.trim_end_matches(':').to_owned());
            method = None;
            in_responses = false;
            continue;
        }
        if indent == 4 && matches!(trimmed, "get:" | "post:") {
            method = Some(trimmed.trim_end_matches(':').to_ascii_uppercase());
            in_responses = false;
            continue;
        }
        if indent == 6 && trimmed == "responses:" {
            in_responses = true;
            continue;
        }
        if in_responses && indent == 8 {
            if let Some(status) = response_status(line) {
                let key = format!(
                    "{} {}",
                    method.as_deref().expect("response method"),
                    path.as_deref().expect("response path")
                );
                result
                    .entry(key)
                    .or_insert_with(BTreeSet::new)
                    .insert(status.to_owned());
            }
        } else if in_responses && !trimmed.is_empty() && indent <= 6 {
            in_responses = false;
        }
    }
    result
}

fn statuses(values: &[&str]) -> BTreeSet<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

#[test]
fn openapi_status_matrix_matches_the_executable_routers() {
    let expected = BTreeMap::from([
        (
            "GET /health/live".to_owned(),
            statuses(&["200", "429", "503"]),
        ),
        (
            "GET /health/ready".to_owned(),
            statuses(&["200", "429", "503"]),
        ),
        (
            "GET /node".to_owned(),
            statuses(&["200", "429", "500", "503"]),
        ),
        (
            "POST /transactions".to_owned(),
            statuses(&[
                "200", "202", "400", "408", "409", "413", "415", "422", "429", "500", "503",
            ]),
        ),
        (
            "POST /transactions/batch".to_owned(),
            statuses(&[
                "200", "400", "408", "409", "413", "415", "422", "429", "500", "503",
            ]),
        ),
        (
            "GET /transactions/{tx_id}".to_owned(),
            statuses(&["200", "400", "404", "429", "500", "503"]),
        ),
        (
            "GET /accounts/{address}".to_owned(),
            statuses(&["200", "400", "404", "429", "500", "503"]),
        ),
        (
            "GET /chain".to_owned(),
            statuses(&["200", "400", "429", "500", "503"]),
        ),
        (
            "GET /admin/lifecycle".to_owned(),
            statuses(&["200", "429", "500", "503"]),
        ),
        (
            "POST /admin/lifecycle/sleep".to_owned(),
            statuses(&["200", "409", "429", "500", "503"]),
        ),
        (
            "POST /admin/lifecycle/wake".to_owned(),
            statuses(&["200", "409", "429", "500", "503"]),
        ),
        (
            "POST /admin/shutdown".to_owned(),
            statuses(&["200", "409", "429", "500", "503"]),
        ),
    ]);

    assert_eq!(operation_statuses(), expected);
}

#[test]
fn every_documented_response_exposes_the_request_id_header() {
    let lines = OPENAPI_CONTRACT.lines().collect::<Vec<_>>();
    for (index, line) in lines.iter().enumerate() {
        if indentation(line) != 8 || response_status(line).is_none() {
            continue;
        }
        let end = lines[index + 1..]
            .iter()
            .position(|candidate| !candidate.trim().is_empty() && indentation(candidate) <= 8)
            .map_or(lines.len(), |offset| index + 1 + offset);
        let response = lines[index..end].join("\n");
        assert!(
            response.contains("$ref: '#/components/responses/")
                || response.contains("x-request-id:"),
            "response at line {} omits x-request-id:\n{}",
            index + 1,
            response
        );
    }

    for component in ["Error:", "RetryableError:", "Overloaded:"] {
        let start = lines
            .iter()
            .position(|line| indentation(line) == 4 && line.trim() == component)
            .expect("response component");
        let end = lines[start + 1..]
            .iter()
            .position(|line| !line.trim().is_empty() && indentation(line) <= 4)
            .map_or(lines.len(), |offset| start + 1 + offset);
        assert!(
            lines[start..end]
                .iter()
                .any(|line| line.trim_start().starts_with("x-request-id:")),
            "{component} omits x-request-id"
        );
    }
    assert!(OPENAPI_CONTRACT.contains("format: uuid"));
}

#[test]
fn linked_receipt_schema_is_present() {
    let receipt: serde_json::Value =
        serde_json::from_str(RESOLVED_RECEIPT_SET_SCHEMA).expect("receipt JSON schema");
    assert_eq!(
        receipt["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
}
