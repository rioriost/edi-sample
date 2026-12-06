use super::super::{Lab, count, receive_and_apply};
use super::{Worker, child_raw_root, pause_until_killed, wait_for};
use edi_local::{Event, Session, Tenant, Transport};
use postgres::Client;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::{env, path::PathBuf, time::Duration};

const IO_TIMEOUT: Duration = Duration::from_secs(5);
const BEFORE_CONNECT: &str = "before-connect";
const AFTER_PAYLOAD: &str = "after-payload";
const CONNECTION_LOSS: &str = "connection-loss";

#[test]
#[ignore = "requires the disposable PostgreSQL 17 lab"]
fn killed_senders_are_reconciled_without_resending() {
    if child_raw_root().is_some() {
        run_sender();
        return;
    }

    for fault in [BEFORE_CONNECT, AFTER_PAYLOAD] {
        let mut fixture = Fixture::new(fault);
        let mut sender = fixture.spawn(
            "recovery::delivery_faults::killed_senders_are_reconciled_without_resending",
            fault,
        );
        wait_for("the sender to commit its attempt", || {
            sender.assert_running();
            (fixture.state() == "sending").then_some(())
        });
        assert_eq!(
            count(&mut fixture.admin, "delivery_attempt", &fixture.key),
            1
        );

        let connection = if fault == BEFORE_CONNECT {
            fixture.assert_no_pending_connection();
            None
        } else {
            Some(fixture.receive_payload())
        };
        sender.assert_running();
        assert_eq!(fixture.state(), "sending");
        sender.kill_and_wait();
        drop(connection);
        fixture.assert_no_pending_connection();
        assert_eq!(fixture.state(), "sending");

        let mut operator = fixture.lab.runtime(Tenant::A);
        assert!(operator.mark_interrupted(&fixture.key).unwrap());
        fixture.assert_no_retry();
    }
}

#[test]
#[ignore = "requires the disposable PostgreSQL 17 lab"]
fn connection_loss_after_payload_is_not_requeued() {
    if child_raw_root().is_some() {
        run_sender();
        return;
    }

    let mut fixture = Fixture::new(CONNECTION_LOSS);
    let mut sender = fixture.spawn(
        "recovery::delivery_faults::connection_loss_after_payload_is_not_requeued",
        CONNECTION_LOSS,
    );
    let connection = fixture.receive_payload();
    sender.assert_running();
    assert_eq!(fixture.state(), "sending");
    drop(connection);
    sender.wait_success();

    fixture.assert_no_retry();
}

fn run_sender() {
    let fault = env::var("EDI_RECOVERY_DELIVERY_FAULT").unwrap();
    let key = env::var("EDI_RECOVERY_DELIVERY_KEY").unwrap();
    let addr = env::var("EDI_RECOVERY_DELIVERY_ADDR")
        .unwrap()
        .parse()
        .unwrap();
    let socket = PathBuf::from(env::var_os("EDI_PG_SOCKET").unwrap());
    let mut sender = Session::connect(&socket, Tenant::A).unwrap();
    let attempt = sender.start_delivery(&key).unwrap().unwrap();
    if fault == BEFORE_CONNECT {
        pause_until_killed();
    }

    let mut stream = send_payload(addr, attempt.payload());
    if fault == AFTER_PAYLOAD {
        pause_until_killed();
    }

    assert_eq!(fault, CONNECTION_LOSS);
    stream.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
    match stream.read_exact(&mut [0]) {
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::UnexpectedEof
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
            ) => {}
        result => panic!("expected connection loss without acknowledgment, got {result:?}"),
    }
    sender
        .finish_delivery(attempt, Transport::Uncertain)
        .unwrap();
}

fn send_payload(addr: SocketAddr, payload: &[u8]) -> TcpStream {
    assert_eq!(addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    let mut stream = TcpStream::connect_timeout(&addr, IO_TIMEOUT).unwrap();
    stream.set_write_timeout(Some(IO_TIMEOUT)).unwrap();
    stream.write_all(payload).unwrap();
    // A write half-close frames the test payload while leaving the ACK direction open.
    stream.shutdown(Shutdown::Write).unwrap();
    stream
}

struct Fixture {
    lab: Lab,
    admin: Client,
    key: String,
    event: Event,
    partner: TcpListener,
}

impl Fixture {
    fn new(fault: &str) -> Self {
        let lab = Lab::new();
        let nonce = lab.raw.path().file_name().unwrap().to_str().unwrap();
        let key = format!("p2-delivery-{fault}-{}", nonce.trim_start_matches('.'));
        let mut worker = lab.runtime(Tenant::A);
        receive_and_apply(&mut worker, lab.raw.path(), &key, &key);
        let event = worker.event_to_publish(&key).unwrap().unwrap();
        worker.mark_published(&event).unwrap();
        assert!(worker.consume(&event).unwrap());

        let partner = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        partner.set_nonblocking(true).unwrap();
        let admin = lab.db("edi_bootstrap");
        let mut fixture = Self {
            lab,
            admin,
            key,
            event,
            partner,
        };
        assert_eq!(fixture.state(), "queued");
        fixture
    }

    fn spawn(&self, test: &str, fault: &str) -> Worker {
        Worker::spawn(
            &self.lab,
            test,
            &[
                ("EDI_RECOVERY_DELIVERY_FAULT", fault),
                ("EDI_RECOVERY_DELIVERY_KEY", &self.key),
                (
                    "EDI_RECOVERY_DELIVERY_ADDR",
                    &self.partner.local_addr().unwrap().to_string(),
                ),
            ],
        )
    }

    fn state(&mut self) -> String {
        self.admin
            .query_one(
                "SELECT state FROM edi.delivery
                 WHERE tenant_id=$1 AND agreement_id='order-v1' AND message_key=$2",
                &[&Tenant::A.role(), &self.key],
            )
            .unwrap()
            .get(0)
    }

    fn poll_connection(&self) -> Option<TcpStream> {
        match self.partner.accept() {
            Ok((stream, _)) => Some(stream),
            Err(error) if error.kind() == ErrorKind::WouldBlock => None,
            Err(error) => panic!("accept loopback connection: {error}"),
        }
    }

    fn receive_payload(&self) -> TcpStream {
        let mut stream = wait_for("the sender to connect", || self.poll_connection());
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
        let key = &self.key;
        let expected = format!(
            r#"{{"message_key":"{key}","order_id":"{key}","quantity":2,"unit_price_minor":125,"total_minor":250,"currency":"USD"}}"#
        );
        let mut bytes = vec![0; expected.len()];
        stream.read_exact(&mut bytes).unwrap();
        assert_eq!(bytes, expected.as_bytes());
        assert_eq!(
            stream.read(&mut [0]).unwrap(),
            0,
            "unexpected trailing bytes"
        );
        stream
    }

    fn assert_no_pending_connection(&self) {
        assert!(
            self.poll_connection().is_none(),
            "unexpected connection for {}",
            self.key
        );
    }

    fn assert_no_retry(&mut self) {
        assert_eq!(self.state(), "unknown");
        let mut consumer = self.lab.runtime(Tenant::A);
        assert!(!consumer.consume(&self.event).unwrap());
        assert_eq!(self.state(), "unknown", "broker replay must not requeue");
        assert!(self.send_if_authorized(&mut consumer).is_none());
        assert!(
            self.send_if_authorized(&mut self.lab.runtime(Tenant::A))
                .is_none()
        );
        self.assert_no_pending_connection();
        assert_eq!(self.state(), "unknown");
        assert_eq!(count(&mut self.admin, "consumer_ledger", &self.key), 1);
        assert_eq!(count(&mut self.admin, "delivery_attempt", &self.key), 1);
        assert_eq!(count(&mut self.admin, "ack", &self.key), 0);
    }

    fn send_if_authorized(&self, sender: &mut Session) -> Option<TcpStream> {
        sender
            .start_delivery(&self.key)
            .unwrap()
            .map(|attempt| send_payload(self.partner.local_addr().unwrap(), attempt.payload()))
    }
}
