use huntsman_recon::ckan::{self, Records};
use huntsman_recon::fetch::Fetched;
use huntsman_recon::http::Response;
use huntsman_recon::source_outcome::{SourceExecutionOutcome, SourceOutcomeKind};

fn parsed_page(body: &str) -> (SourceExecutionOutcome, Records) {
    let fetched = Fetched {
        outcome: SourceExecutionOutcome::inconclusive(
            "ckan_test",
            100,
            "HTTP 200 was not yet parsed",
        ),
        response: Some(Response {
            status: 200,
            headers: Vec::new(),
            body: body.as_bytes().to_vec(),
            truncated: false,
        }),
        final_url: "https://example.test/datastore_search".to_owned(),
        redirects: 0,
        credential_sent: None,
        redirect_refused: None,
        not_sent_hop: None,
    };
    ckan::parse_datastore("ckan_test", 100, fetched)
}

#[test]
fn incomplete_envelopes_do_not_validate_absence() {
    for body in [
        r#"{"result":{"total":0,"records":[]}}"#,
        r#"{"success":true,"result":{"total":0}}"#,
        r#"{"success":true,"result":{}}"#,
        r#"{"success":true,"result":{"total":3,"records":[]}}"#,
        r#"{"success":true,"result":{"records":[]}}"#,
    ] {
        let (outcome, records) = parsed_page(body);
        assert_ne!(
            outcome.kind,
            SourceOutcomeKind::ValidZero,
            "body {body:?} must not validate zero"
        );
        assert!(records.is_empty());
    }

    let (missing_success, _) = parsed_page(r#"{"result":{"total":0,"records":[]}}"#);
    assert_eq!(missing_success.kind, SourceOutcomeKind::SchemaDrift);
    let (empty_partial, _) = parsed_page(r#"{"success":true,"result":{"total":3,"records":[]}}"#);
    assert_eq!(empty_partial.kind, SourceOutcomeKind::Inconclusive);
}

#[test]
fn explicit_counts_validate_zero_and_preserve_partial_positive_rows() {
    let (zero, records) = parsed_page(r#"{"success":true,"result":{"total":0,"records":[]}}"#);
    assert_eq!(zero.kind, SourceOutcomeKind::ValidZero);
    assert!(records.is_empty());

    let (complete, records) =
        parsed_page(r#"{"success":true,"result":{"total":1,"records":[{"Name":"ACME"}]}}"#);
    assert_eq!(complete.kind, SourceOutcomeKind::Success);
    assert_eq!(records.len(), 1);
    assert!(complete.detail.is_none());

    let (partial, records) =
        parsed_page(r#"{"success":true,"result":{"total":2,"records":[{"Name":"ACME"}]}}"#);
    assert_eq!(partial.kind, SourceOutcomeKind::Success);
    assert_eq!(records.len(), 1);
    assert!(
        partial
            .detail
            .as_deref()
            .is_some_and(|detail| detail.contains("absence of a record"))
    );

    let (unknown_total, records) =
        parsed_page(r#"{"success":true,"result":{"records":[{"Name":"ACME"}]}}"#);
    assert_eq!(unknown_total.kind, SourceOutcomeKind::Success);
    assert_eq!(records.len(), 1);
    assert!(
        unknown_total
            .detail
            .as_deref()
            .is_some_and(|detail| detail.contains("completeness is unknown"))
    );
}

#[test]
fn inconsistent_counts_and_local_nonmatches_never_become_zero() {
    let (inconsistent, records) =
        parsed_page(r#"{"success":true,"result":{"total":0,"records":[{"Name":"ACME"}]}}"#);
    assert_eq!(inconsistent.kind, SourceOutcomeKind::SchemaDrift);
    assert!(records.is_empty());

    for body in [
        r#"{"success":true,"result":{"total":3,"records":[]}}"#,
        r#"{"success":true,"result":{"records":[]}}"#,
        r#"{"success":true,"result":{"total":2,"records":[{"Name":"OTHER"}]}}"#,
        r#"{"success":true,"result":{"records":[{"Name":"OTHER"}]}}"#,
    ] {
        let (outcome, _) = parsed_page(body);
        let reconciled = ckan::reconcile_matches(outcome, 0, "ckan_test", 100);
        assert_ne!(
            reconciled.kind,
            SourceOutcomeKind::ValidZero,
            "body {body:?} must not reconcile to a valid zero"
        );
    }
}
