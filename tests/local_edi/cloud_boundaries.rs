use super::{LEASE, Lab, count, envelope, receive_and_apply};
use edi_local::{
    BrokerDelivery, BrokerReceiver, ConsumeOutcome, Error, RawStore, Receipt, Tenant, Transport,
};

#[test]
fn deployment_profile_rejects_managed_commands_before_startup() {
    use std::{ffi::OsString, os::unix::ffi::OsStringExt, process::Command};

    let held = "--p3-held-credentials-stdin";
    let managed_commands: &[(&str, &[&str])] = &[
        (env!("CARGO_BIN_EXE_edi-local-gateway"), &["--azure-p2"]),
        (env!("CARGO_BIN_EXE_edi-local-gateway"), &[held]),
        #[cfg(all(feature = "horizondb", feature = "azure-blob"))]
        (env!("CARGO_BIN_EXE_edi-p2-apply"), &[]),
        #[cfg(all(feature = "horizondb", feature = "azure-blob"))]
        (env!("CARGO_BIN_EXE_edi-p2-apply"), &[held]),
        #[cfg(feature = "service-bus")]
        (
            env!("CARGO_BIN_EXE_edi-p2-broker"),
            &["publish", "--horizondb"],
        ),
        #[cfg(feature = "service-bus")]
        (env!("CARGO_BIN_EXE_edi-p2-broker"), &["consume", held]),
        #[cfg(feature = "partner-https")]
        (env!("CARGO_BIN_EXE_edi-p2-dispatch"), &["--horizondb"]),
        #[cfg(feature = "partner-https")]
        (env!("CARGO_BIN_EXE_edi-p2-dispatch"), &[held]),
    ];
    for (binary, args) in managed_commands {
        for value in [
            None,
            Some("development-test"),
            Some(""),
            Some("production-like "),
        ] {
            let mut command = Command::new(binary);
            command.env_clear().args(*args);
            if let Some(value) = value {
                command.env("EDI_DEPLOYMENT_PROFILE", value);
            }
            let result = command.output().unwrap();
            let expected = match value {
                None | Some("development-test") => {
                    "managed EDI requires EDI_DEPLOYMENT_PROFILE=production-like"
                }
                _ => {
                    "invalid EDI_DEPLOYMENT_PROFILE; expected exactly development-test or production-like"
                }
            };
            assert_eq!(result.status.code(), Some(1), "{binary} {args:?}");
            assert!(result.stdout.is_empty(), "{binary} {args:?}");
            assert!(
                String::from_utf8_lossy(&result.stderr)
                    .trim_end()
                    .ends_with(expected)
            );
        }
    }

    let invalid_local = Command::new(env!("CARGO_BIN_EXE_edi-local-gateway"))
        .env_clear()
        .env("EDI_DEPLOYMENT_PROFILE", OsString::from_vec(vec![0xff]))
        .output()
        .unwrap();
    assert_eq!(invalid_local.status.code(), Some(1));
    assert!(invalid_local.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&invalid_local.stderr).contains("invalid EDI_DEPLOYMENT_PROFILE")
    );
}

#[cfg(all(feature = "horizondb", feature = "azure-blob"))]
mod apply_cli {
    use std::process::{Command, Output};

    const FLAG: &str = "--p3-held-credentials-stdin";
    const RUN: &str = "11111111-2222-4333-8444-555555555555";
    const WRITER: &str = "azhdp3ediha123456789abcd.rw.pinned.japaneast.horizondb.azure.com";
    const ACCOUNT: &str = "stp3ediha123456789abcd";
    const KEY: &str = "p3ha-11111111222243338444555555555555-01";
    const CA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"); // Not a CA.

    fn command(held: bool, tenant: &str, key: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_edi-p2-apply"));
        command
            .env_clear()
            .env("EDI_DEPLOYMENT_PROFILE", "production-like");
        if held {
            command.arg(FLAG);
        }
        command.args([tenant, WRITER]);
        if held {
            command.arg("10.66.0.68");
        }
        command.args([
            CA,
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            ACCOUNT,
            "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            key,
        ]);
        command
    }

    fn assert_failed(output: Output, stderr: &str) {
        assert_failed_with_stdout(output, b"", stderr);
    }

    fn assert_failed_with_stdout(output: Output, stdout: &[u8], stderr: &str) {
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(output.stdout, stdout);
        assert_eq!(
            output.stderr,
            format!("edi-p2-apply: {stderr}\n").as_bytes()
        );
    }

    #[test]
    fn p2_positional_apply_keeps_both_tenants() {
        for tenant in ["a", "b"] {
            assert_failed(
                command(false, tenant, "ordinary-p2-order")
                    .output()
                    .unwrap(),
                "invalid P2 HorizonDB configuration",
            );
        }
    }

    #[test]
    fn held_apply_flag_does_not_widen_scope() {
        let output = command(true, "b", KEY)
            .env("EDI_P3_HA_RUN_ID", RUN)
            .output()
            .unwrap();
        #[cfg(not(feature = "p3-edi-ha-diagnostics"))]
        assert_failed(
            output,
            "usage: edi-p2-apply {a|b} WRITER_FQDN DB_CA_PEM DB_UAMI_CLIENT_ID BLOB_ACCOUNT BLOB_UAMI_CLIENT_ID MESSAGE_KEY",
        );
        #[cfg(feature = "p3-edi-ha-diagnostics")]
        {
            assert_failed(output, "invalid P3 held apply configuration");
            for output in [
                command(true, "a", KEY).output().unwrap(),
                command(true, "a", "ordinary-p2-order")
                    .env("EDI_P3_HA_RUN_ID", RUN)
                    .output()
                    .unwrap(),
            ] {
                assert_failed(output, "invalid P3 held apply diagnostic scope");
            }
            assert_failed(
                command(true, "a", KEY)
                    .env("EDI_P3_HA_RUN_ID", RUN)
                    .arg("credential.in.argv")
                    .output()
                    .unwrap(),
                "invalid P3 held apply configuration",
            );
        }
    }

    #[cfg(all(
        feature = "p3-edi-ha-diagnostics",
        any(target_os = "linux", target_os = "macos")
    ))]
    #[test]
    fn held_apply_pipe_is_validated_before_opening_connections() {
        use std::{
            fs::File,
            io::Write,
            mem::MaybeUninit,
            process::Stdio,
            time::{SystemTime, UNIX_EPOCH},
        };

        let output = command(true, "a", KEY)
            .env("EDI_P3_HA_RUN_ID", RUN)
            .stdin(File::open(CA).unwrap())
            .output()
            .unwrap();
        // SAFETY: getuid takes no pointers.
        if unsafe { libc::getuid() } == 0 {
            assert_failed(output, "P3 held apply process protection unavailable");
            return;
        }
        assert_failed(
            output,
            "P3 held apply credentials require an anonymous stdin pipe",
        );

        let run = |input: &[u8]| {
            let mut child = command(true, "a", KEY)
                .env("EDI_P3_HA_RUN_ID", RUN)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(input).unwrap();
            child.wait_with_output().unwrap()
        };
        assert_failed_with_stdout(
            run(b"synthetic.db.token"),
            b"held-credentials-ready\n",
            "invalid P3 held apply credential envelope",
        );

        let wall = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let mut mono = MaybeUninit::<libc::timespec>::uninit();
        // SAFETY: this syscall initializes the timespec on success.
        let mono = unsafe {
            assert_eq!(
                libc::clock_gettime(libc::CLOCK_MONOTONIC, mono.as_mut_ptr()),
                0
            );
            mono.assume_init()
        };
        let frame = serde_json::json!({
            "version": 1,
            "deadline_unix_ms": wall.as_millis() as u64 + 30_000,
            "deadline_monotonic_ns": (mono.tv_sec as u64 + 30) * 1_000_000_000 + mono.tv_nsec as u64,
            "db": {"token": "synthetic.db.token", "expires_on": wall.as_secs() + 600},
            "blob": {"token": "synthetic.reader.token", "expires_on": wall.as_secs() + 600},
        });
        assert_failed_with_stdout(
            run(&serde_json::to_vec(&frame).unwrap()),
            b"held-credentials-ready\n",
            "invalid P3 held HorizonDB configuration",
        );
    }
}

struct TestStore<'a> {
    root: &'a std::path::Path,
    fail_write: bool,
    wrong_bytes: Option<Vec<u8>>,
}

impl RawStore for TestStore<'_> {
    fn store(&self, tenant: Tenant, hash: &str, bytes: &[u8]) -> Result<(), Error> {
        self.root.store(tenant, hash, bytes)?;
        if self.fail_write {
            return Err(Error::RawBackend);
        }
        Ok(())
    }

    fn load(&self, tenant: Tenant, hash: &str) -> Result<Vec<u8>, Error> {
        match &self.wrong_bytes {
            Some(bytes) => Ok(bytes.clone()),
            None => self.root.load(tenant, hash),
        }
    }
}

#[test]
#[ignore = "requires the disposable PostgreSQL 17 lab"]
fn uncertain_raw_create_has_no_receipt_and_tampered_bytes_have_no_business_effect() {
    let lab = Lab::new();
    let mut worker = lab.runtime(Tenant::A);
    let mut admin = lab.db("edi_bootstrap");
    let key = "raw-adapter-retry";
    let bytes = envelope(key, "raw-adapter-order", 2);
    let mut store = TestStore {
        root: lab.raw.path(),
        fail_write: true,
        wrong_bytes: None,
    };
    assert!(matches!(
        worker.receive_with_store(&store, &bytes),
        Err(Error::RawBackend)
    ));
    assert_eq!(count(&mut admin, "inbox", key), 0);

    store.fail_write = false;
    assert_eq!(
        worker.receive_with_store(&store, &bytes).unwrap(),
        Receipt::Stored
    );
    assert_eq!(
        worker.receive_with_store(&store, &bytes).unwrap(),
        Receipt::Duplicate
    );
    let claim = worker.claim(key, LEASE).unwrap().unwrap();
    store.wrong_bytes = Some(envelope(key, "raw-adapter-order", 3));
    assert!(matches!(
        worker.apply_with_store(&store, &claim),
        Err(Error::RawMismatch)
    ));
    assert_eq!(count(&mut admin, "orders", key), 0);
    assert_eq!(count(&mut admin, "outbox", key), 0);
    store.wrong_bytes = None;
    assert!(worker.apply_with_store(&store, &claim).unwrap());
    assert_eq!(count(&mut admin, "orders", key), 1);
}

#[test]
#[ignore = "requires the disposable PostgreSQL 17 lab"]
fn broker_relay_is_tenant_scoped_and_stops_before_retrying_an_uncertain_send() {
    let lab = Lab::new();
    let mut relay = lab.runtime(Tenant::A);
    let mut other_tenant = lab.runtime(Tenant::B);
    let [first, uncertain, last] = ["0-broker-a", "0-broker-m", "0-broker-z"];
    for key in [last, uncertain, first] {
        receive_and_apply(&mut relay, lab.raw.path(), key, key);
    }
    receive_and_apply(&mut other_tenant, lab.raw.path(), first, first);

    for limit in [0, 33] {
        assert!(matches!(
            relay.relay_outbox(limit, |_| panic!("out-of-range relay sent a message")),
            Err(Error::InvalidInput)
        ));
    }

    let mut accepted = Vec::new();
    assert!(matches!(
        relay.relay_outbox(3, |message| {
            accepted.push((message.message_id().to_owned(), message.body().to_vec()));
            if accepted.len() == 2 {
                Err(Error::BrokerTransport)
            } else {
                Ok(())
            }
        }),
        Err(Error::BrokerTransport)
    ));
    assert_eq!(
        accepted
            .iter()
            .map(|(id, _)| id.as_str())
            .collect::<Vec<_>>(),
        [
            "edi_tenant_a:order-v1:0-broker-a",
            "edi_tenant_a:order-v1:0-broker-m"
        ]
    );
    assert!(relay.event_to_publish(first).unwrap().is_none());
    assert!(relay.event_to_publish(uncertain).unwrap().is_some());
    assert!(relay.event_to_publish(last).unwrap().is_some());
    assert!(other_tenant.event_to_publish(first).unwrap().is_some());

    let (id, body) = &accepted[1];
    assert_eq!(
        relay
            .relay_outbox(1, |message| {
                assert_eq!(message.message_id(), id);
                assert_eq!(message.body(), body);
                Ok(())
            })
            .unwrap(),
        1
    );
    assert!(relay.event_to_publish(uncertain).unwrap().is_none());
    assert!(relay.event_to_publish(last).unwrap().is_some());
    assert_eq!(
        relay
            .relay_outbox(1, |message| {
                assert_eq!(message.message_id(), "edi_tenant_a:order-v1:0-broker-z");
                Ok(())
            })
            .unwrap(),
        1
    );
    assert!(relay.event_to_publish(last).unwrap().is_none());
    assert_eq!(
        other_tenant
            .relay_outbox(1, |message| {
                assert_eq!(message.message_id(), "edi_tenant_b:order-v1:0-broker-a");
                Ok(())
            })
            .unwrap(),
        1
    );
}

#[derive(Default)]
struct TestBroker<'a> {
    delivery: Option<BrokerDelivery>,
    receive_error: Option<Error>,
    complete: Option<&'a mut dyn FnMut() -> Result<(), Error>>,
    dead_letter_error: Option<Error>,
    calls: Vec<&'static str>,
}

impl BrokerReceiver for TestBroker<'_> {
    fn receive(&mut self) -> Result<Option<BrokerDelivery>, Error> {
        self.calls.push("receive");
        match self.receive_error.take() {
            Some(error) => Err(error),
            None => Ok(self.delivery.take()),
        }
    }

    fn complete(&mut self) -> Result<(), Error> {
        self.calls.push("complete");
        self.complete.as_mut().map_or(Ok(()), |complete| complete())
    }

    fn dead_letter(&mut self) -> Result<(), Error> {
        self.calls.push("dead_letter");
        self.dead_letter_error.take().map_or(Ok(()), Err)
    }
}

#[test]
#[ignore = "requires the disposable PostgreSQL 17 lab"]
fn broker_worker_dead_letters_only_poison_and_settles_after_consumer_commit() {
    let lab = Lab::new();
    let mut relay = lab.runtime(Tenant::A);
    let mut consumer = lab.runtime(Tenant::A);
    let mut other_tenant = lab.runtime(Tenant::B);
    let mut admin = lab.db("edi_bootstrap");
    let key = "broker-boundary-retry";
    receive_and_apply(&mut relay, lab.raw.path(), key, "broker-boundary-order");

    let mut accepted = None;
    assert!(matches!(
        relay.publish(key, |message| {
            accepted = Some((message.message_id().to_owned(), message.body().to_vec()));
            Err(Error::BrokerTransport)
        }),
        Err(Error::BrokerTransport)
    ));
    let (id, body) = accepted.unwrap();
    let valid = || BrokerDelivery::Envelope {
        message_id: id.clone(),
        body: body.clone(),
    };

    let mut empty = TestBroker::default();
    assert_eq!(
        consumer.receive_from_broker(&mut empty).unwrap(),
        ConsumeOutcome::Empty
    );
    assert_eq!(empty.calls, ["receive"]);

    let mut failed_receive = TestBroker {
        receive_error: Some(Error::InvalidBrokerMessage),
        ..Default::default()
    };
    assert!(matches!(
        consumer.receive_from_broker(&mut failed_receive),
        Err(Error::InvalidBrokerMessage)
    ));
    assert_eq!(failed_receive.calls, ["receive"]);

    for (session, delivery) in [
        (&mut other_tenant, valid()),
        (
            &mut consumer,
            BrokerDelivery::Envelope {
                message_id: "wrong-id".to_owned(),
                body: body.clone(),
            },
        ),
    ] {
        let mut poison = TestBroker {
            delivery: Some(delivery),
            ..Default::default()
        };
        assert_eq!(
            session.receive_from_broker(&mut poison).unwrap(),
            ConsumeOutcome::DeadLettered
        );
        assert_eq!(poison.calls, ["receive", "dead_letter"]);
    }

    let mut malformed = TestBroker {
        delivery: Some(BrokerDelivery::Malformed),
        dead_letter_error: Some(Error::BrokerTransport),
        ..Default::default()
    };
    assert!(matches!(
        consumer.receive_from_broker(&mut malformed),
        Err(Error::BrokerTransport)
    ));
    assert_eq!(malformed.calls, ["receive", "dead_letter"]);

    let mut missing = TestBroker {
        delivery: Some(BrokerDelivery::Envelope {
            message_id: "edi_tenant_a:order-v1:unknown-broker-key".to_owned(),
            body: br#"{"tenant":"edi_tenant_a","agreement":"order-v1","message_key":"unknown-broker-key"}"#.to_vec(),
        }),
        ..Default::default()
    };
    assert!(matches!(
        consumer.receive_from_broker(&mut missing),
        Err(Error::MissingEvent)
    ));
    assert_eq!(missing.calls, ["receive"]);
    assert_eq!(count(&mut admin, "delivery", key), 0);

    let mut lose_completion = || {
        assert_eq!(count(&mut admin, "delivery", key), 1);
        assert_eq!(count(&mut admin, "consumer_ledger", key), 1);
        Err(Error::BrokerTransport)
    };
    let mut first = TestBroker {
        delivery: Some(valid()),
        complete: Some(&mut lose_completion),
        ..Default::default()
    };
    assert!(matches!(
        consumer.receive_from_broker(&mut first),
        Err(Error::BrokerTransport)
    ));
    assert_eq!(first.calls, ["receive", "complete"]);
    assert!(relay.publish(key, |_| Ok(())).unwrap());

    let attempt = consumer.start_delivery(key).unwrap().unwrap();
    consumer
        .finish_delivery(attempt, Transport::Uncertain)
        .unwrap();
    let mut redelivery = TestBroker {
        delivery: Some(valid()),
        ..Default::default()
    };
    assert_eq!(
        consumer.receive_from_broker(&mut redelivery).unwrap(),
        ConsumeOutcome::Duplicate
    );
    assert_eq!(redelivery.calls, ["receive", "complete"]);
    assert!(consumer.start_delivery(key).unwrap().is_none());
    assert_eq!(count(&mut admin, "delivery", key), 1);
    assert_eq!(count(&mut admin, "consumer_ledger", key), 1);
    assert_eq!(count(&mut admin, "delivery_attempt", key), 1);
}
