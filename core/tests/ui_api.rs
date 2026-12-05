use jsonschema::{Draft, PatternOptions};
use serde_json::{Value, json};

#[test]
fn inventory_source_ids_fit_the_platform_pattern_budget() {
    let api: Value = serde_json::from_str(include_str!("../../api/openapi.json")).unwrap();
    let source_id = &api["components"]["schemas"]["Candidate"]["properties"]["sourceId"];
    // Platform compiles each UI operation schema with a 32 KiB regex budget.
    let validator = jsonschema::options()
        .with_draft(Draft::Draft202012)
        .with_pattern_options(
            PatternOptions::regex()
                .size_limit(32 * 1024)
                .dfa_size_limit(32 * 1024),
        )
        .build(source_id)
        .expect("the installed Platform must be able to register read-inventory");

    let max = "a".repeat(128);
    let too_long = "a".repeat(129);
    for source in [
        Value::Null,
        json!(format!("label:{max}")),
        json!(format!("name:{max}")),
        json!(format!("compose:{max}/{max}")),
    ] {
        assert!(validator.is_valid(&source), "{source}");
    }
    for source in [
        json!(format!("label:{too_long}")),
        json!(format!("name:{too_long}")),
        json!(format!("compose:{too_long}/web")),
        json!(format!("compose:project/{too_long}")),
        json!("compose:project/web/extra"),
        json!("label:project/web"),
    ] {
        assert!(!validator.is_valid(&source), "{source}");
    }
}
