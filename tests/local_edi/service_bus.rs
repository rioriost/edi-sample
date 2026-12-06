use super::{Lab, count, receive_and_apply};
use edi_local::{Tenant, Transport};
use std::{fs, path::PathBuf, process::Command};

// Model two lost responses on the pipe without requiring Azure credentials or a network broker.
const LOST_RESPONSES: &str = r#"
import json
import os
import sys
from pathlib import Path

def reply(**fields):
    print(json.dumps(fields), flush=True)

mode, tenant, _, _ = sys.argv[1:]
assert tenant == "a"
assert os.environ["EDI_DEPLOYMENT_PROFILE"] == "development-test"
state = Path(__file__).with_suffix(".json")
prior = json.loads(state.read_text()) if state.exists() else None
reply(status="ready")
request = json.loads(sys.stdin.readline())
if mode == "publish":
    assert request.pop("op") == "send"
    if prior is None:
        state.write_text(json.dumps(request))
        reply(status="error", code="send")
        raise SystemExit(1)
    assert prior == request
    reply(status="ok")
else:
    assert request == {"op": "receive"}
    assert prior is not None
    lost = prior.pop("lost", False)
    reply(status="message", **prior)
    assert json.loads(sys.stdin.readline()) == {"op": "complete"}
    if not lost:
        state.write_text(json.dumps({**prior, "lost": True}))
        reply(status="error", code="complete")
        raise SystemExit(1)
    state.unlink()
    reply(status="ok")
assert not sys.stdin.read()
"#;

#[test]
#[ignore = "requires disposable PostgreSQL 17 and local Python; no Azure connection"]
fn broker_cli_keeps_state_consistent_when_send_and_complete_responses_are_lost() {
    let lab = Lab::new();
    let mut a = lab.runtime(Tenant::A);
    let mut b = lab.runtime(Tenant::B);
    let mut admin = lab.db("edi_bootstrap");
    let key = "pipe-response-loss";
    for session in [&mut a, &mut b] {
        receive_and_apply(session, lab.raw.path(), key, "pipe-order");
    }

    let tmp = tempfile::tempdir().unwrap();
    let bridge = tmp.path().join("fake_bridge.py");
    fs::write(&bridge, LOST_RESPONSES).unwrap();
    let python = Command::new("python3")
        .args(["-I", "-B", "-c", "import sys; print(sys.executable)"])
        .output()
        .unwrap();
    assert!(python.status.success());
    let python = PathBuf::from(std::str::from_utf8(&python.stdout).unwrap().trim());
    assert!(python.is_absolute());
    let run = |mode: &str| {
        Command::new(env!("CARGO_BIN_EXE_edi-p2-broker"))
            .env_remove("EDI_DEPLOYMENT_PROFILE")
            .arg(mode)
            .arg(&lab.socket)
            .args([
                "a",
                "synthetic.servicebus.windows.net",
                "00000000-0000-0000-0000-000000000001",
            ])
            .arg(&python)
            .arg(&bridge)
            .output()
            .unwrap()
    };

    let send = run("publish");
    assert!(!send.status.success());
    assert!(
        std::str::from_utf8(&send.stderr)
            .unwrap()
            .contains("failed at send")
    );
    assert!(a.event_to_publish(key).unwrap().is_some());

    let send = run("publish");
    assert!(
        send.status.success(),
        "{}",
        String::from_utf8_lossy(&send.stderr)
    );
    assert_eq!(send.stdout, b"published=1\n");
    assert!(a.event_to_publish(key).unwrap().is_none());
    assert!(b.event_to_publish(key).unwrap().is_some());

    let consume = run("consume");
    assert!(!consume.status.success());
    assert!(
        std::str::from_utf8(&consume.stderr)
            .unwrap()
            .contains("failed at complete")
    );
    assert_eq!(count(&mut admin, "consumer_ledger", key), 1);
    assert_eq!(count(&mut admin, "delivery", key), 1);

    let consume = run("consume");
    assert!(
        consume.status.success(),
        "{}",
        String::from_utf8_lossy(&consume.stderr)
    );
    assert_eq!(consume.stdout, b"broker=duplicate\n");
    assert_eq!(count(&mut admin, "consumer_ledger", key), 1);
    assert_eq!(count(&mut admin, "delivery", key), 1);
    let delivery = a.start_delivery(key).unwrap().unwrap();
    a.finish_delivery(delivery, Transport::Uncertain).unwrap();
    assert!(a.start_delivery(key).unwrap().is_none());
    assert!(b.start_delivery(key).unwrap().is_none());
    assert_eq!(count(&mut admin, "delivery_attempt", key), 1);
}
