use linux_sentinel::{
    auth::parse_journal_record,
    event::SecurityEvent,
    rules::detect_ssh_failure_bursts,
};

#[test]
fn journal_fixture_produces_expected_ssh_burst_alert() {
    let events: Vec<SecurityEvent> = include_str!("fixtures/auth-journal.jsonl")
        .lines()
        .map(|line| parse_journal_record(line, 8_192).expect("fixture record parses"))
        .flatten()
        .collect();

    let alerts = detect_ssh_failure_bursts(&events, 5, 300_000_000)
        .expect("rule parameters are valid");

    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].source_address, "192.0.2.10");
    assert_eq!(alerts[0].observed_failures, 5);
    assert_eq!(alerts[0].threshold, 5);
}
