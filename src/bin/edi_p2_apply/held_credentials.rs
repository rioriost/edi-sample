//! Tenant A held leaf stdin protocol (`--p3-held-credentials-stdin`).
//!
//! After protecting the process, the leaf writes `held-credentials-ready` and
//! a newline to stdout. Only then does the trusted launcher send one
//! EOF-terminated JSON object in an anonymous pipe. `deadline_unix_ms` (Unix
//! epoch milliseconds) and `deadline_monotonic_ns` (the host's absolute
//! CLOCK_MONOTONIC) are both capped to its attempt/lease. Apply requires
//! separate `db` and `blob` grants; apply's `blob` is `raw_reader_client_id`,
//! while gateway ingress's `blob` is `raw_writer_client_id`, never the reader.
//! Both use the same Blob SDK scope, so the trusted launcher must pin the
//! correct identity. Dispatch and gateway ACK accept only `db`. `expires_on`
//! is the actual token expiry in Unix epoch seconds.
//! Grant identity/claims are checked by the launcher; services authenticate
//! the bearer. This leaf checks scope, shape and lifetime, not JWT signatures.

use azure_core::{
    credentials::{AccessToken, TokenCredential, TokenRequestOptions},
    error::ErrorKind,
    time::OffsetDateTime,
};
use serde::{
    Deserialize, Deserializer,
    de::{MapAccess, Visitor, value::MapAccessDeserializer},
};
use std::{
    fmt,
    io::{self, Write},
    marker::PhantomData,
    mem::MaybeUninit,
    os::fd::RawFd,
    sync::{Arc, atomic},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;

const MAX_TOKEN: usize = 16_384;
pub(super) const MAX_FRAME: usize = 2 * MAX_TOKEN + 1024;
const MAX_DB_FRAME: usize = MAX_TOKEN + 1024;
const INPUT_WAIT: Duration = Duration::from_secs(2);
const MAX_BUDGET: Duration = Duration::from_secs(45);
const MAX_TOKEN_LIFE: Duration = Duration::from_secs(48 * 60 * 60);
pub(super) const DATABASE_SCOPE: &str = "https://ossrdbms-aad.database.windows.net/.default";
const BLOB_SCOPE: &str = "https://storage.azure.com/.default";
const INVALID: &str = "invalid P3 held apply credential envelope";
const INPUT_TIMEOUT: &str = "P3 held apply credential input timed out";
pub(super) const DEADLINE: &str = "P3 held apply deadline expired";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope<'a> {
    version: u8,
    deadline_unix_ms: u64,
    deadline_monotonic_ns: u64,
    #[serde(borrow, deserialize_with = "object")]
    db: Grant<'a>,
    #[serde(borrow, deserialize_with = "object")]
    blob: Grant<'a>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DatabaseEnvelope<'a> {
    version: u8,
    deadline_unix_ms: u64,
    deadline_monotonic_ns: u64,
    #[serde(borrow, deserialize_with = "object")]
    db: Grant<'a>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Grant<'a> {
    pub(super) token: &'a str,
    pub(super) expires_on: i64,
}

#[allow(
    dead_code,
    reason = "only the apply binary uses the two-grant entry point"
)]
pub(super) struct HeldCredentials {
    pub budget: Budget,
    pub db: Arc<dyn TokenCredential>,
    pub raw_reader: Arc<dyn TokenCredential>,
}

#[allow(
    dead_code,
    reason = "only the apply binary uses the two-grant entry point"
)]
impl HeldCredentials {
    pub fn from_stdin() -> Result<Self, &'static str> {
        let (frame, length) = read_stdin(MAX_FRAME)?;
        Self::decode(&frame.0[..length])
    }

    fn decode(frame: &[u8]) -> Result<Self, &'static str> {
        let (budget, db, raw_reader) = decode_pair(frame)?;
        Ok(Self {
            budget,
            db: Arc::new(db),
            raw_reader: Arc::new(raw_reader),
        })
    }
}

#[allow(dead_code, reason = "only the gateway binary uses the raw writer")]
pub(super) struct HeldGatewayCredentials {
    pub budget: Budget,
    pub db: Arc<dyn TokenCredential>,
    pub raw_writer: Arc<dyn TokenCredential>,
}

#[allow(dead_code, reason = "only the gateway binary uses the raw writer")]
impl HeldGatewayCredentials {
    pub fn from_stdin() -> Result<Self, &'static str> {
        let (frame, length) = read_stdin(MAX_FRAME)?;
        let (budget, db, raw_writer) = decode_pair(&frame.0[..length])?;
        Ok(Self {
            budget,
            db: Arc::new(db),
            raw_writer: Arc::new(raw_writer),
        })
    }
}

fn decode_pair(frame: &[u8]) -> Result<(Budget, ScopedCredential, ScopedCredential), &'static str> {
    let envelope: Envelope<'_> = decode_object(frame)?;
    if envelope.version != 1
        || envelope
            .db
            .token
            .as_bytes()
            .ct_eq(envelope.blob.token.as_bytes())
            .into()
    {
        return Err(INVALID);
    }
    let budget = Budget::from_deadlines(envelope.deadline_unix_ms, envelope.deadline_monotonic_ns)?;
    Ok((
        budget,
        ScopedCredential::new(DATABASE_SCOPE, envelope.db, budget)?,
        ScopedCredential::new(BLOB_SCOPE, envelope.blob, budget)?,
    ))
}

#[allow(
    dead_code,
    reason = "only dispatch and gateway ACK use the one-grant entry point"
)]
pub(super) struct HeldDatabaseCredentials {
    pub budget: Budget,
    pub db: Arc<dyn TokenCredential>,
}

#[allow(
    dead_code,
    reason = "only dispatch and gateway ACK use the one-grant entry point"
)]
impl HeldDatabaseCredentials {
    pub fn from_stdin() -> Result<Self, &'static str> {
        let (frame, length) = read_stdin(MAX_DB_FRAME)?;
        Self::decode(&frame.0[..length])
    }

    fn decode(frame: &[u8]) -> Result<Self, &'static str> {
        let envelope: DatabaseEnvelope<'_> = decode_object(frame)?;
        if envelope.version != 1 {
            return Err(INVALID);
        }
        let budget =
            Budget::from_deadlines(envelope.deadline_unix_ms, envelope.deadline_monotonic_ns)?;
        Ok(Self {
            budget,
            db: Arc::new(ScopedCredential::new(DATABASE_SCOPE, envelope.db, budget)?),
        })
    }
}

pub(super) fn decode_object<'de, T: Deserialize<'de>>(frame: &'de [u8]) -> Result<T, &'static str> {
    let mut parser = serde_json::Deserializer::from_slice(frame);
    let result = object(&mut parser).map_err(|_| INVALID)?;
    parser.end().map_err(|_| INVALID)?;
    Ok(result)
}

// Derived struct deserialization also accepts positional arrays; the wire
// protocol requires named fields in both the envelope and its grants.
pub(super) fn object<'de, D, T>(parser: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct Object<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for Object<T> {
        type Value = T;

        fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
            out.write_str("a JSON object")
        }

        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }

    parser.deserialize_map(Object(PhantomData))
}

pub(super) fn read_stdin(max_frame: usize) -> Result<(WipedBuffer, usize), &'static str> {
    if !protect_process() {
        return Err("P3 held apply process protection unavailable");
    }
    let fd = libc::STDIN_FILENO;
    if !anonymous_pipe(fd) {
        return Err("P3 held apply credentials require an anonymous stdin pipe");
    }
    {
        let mut out = io::stdout().lock();
        out.write_all(b"held-credentials-ready\n")
            .and_then(|_| out.flush())
            .map_err(|_| "P3 held apply credential readiness unavailable")?;
    }
    read_frame(fd, INPUT_WAIT, max_frame)
}

#[derive(Clone, Copy)]
pub(super) struct Budget {
    wall: Duration,
    monotonic: Duration,
}

impl Budget {
    pub(super) fn from_deadlines(wall_ms: u64, monotonic_ns: u64) -> Result<Self, &'static str> {
        let budget = Self {
            wall: Duration::from_millis(wall_ms),
            monotonic: Duration::from_nanos(monotonic_ns),
        };
        budget.check()?;
        Ok(budget)
    }

    #[cfg(test)]
    pub fn test_for(wall: Duration, monotonic: Duration) -> Self {
        Self {
            wall: wall_now().unwrap() + wall,
            monotonic: monotonic_now().unwrap() + monotonic,
        }
    }

    pub fn remaining(self) -> Option<Duration> {
        let wall = self.wall.checked_sub(wall_now()?)?;
        let monotonic = self.monotonic.checked_sub(monotonic_now()?)?;
        if wall.is_zero() || monotonic.is_zero() || wall > MAX_BUDGET || monotonic > MAX_BUDGET {
            return None;
        }
        Some(wall.min(monotonic))
    }

    pub fn check(self) -> Result<(), &'static str> {
        self.remaining().map(|_| ()).ok_or(DEADLINE)
    }

    pub fn poll_interval(self) -> Option<Duration> {
        // Monotonic sleep alone would not notice a forward wall-clock step.
        self.remaining()
            .map(|delay| delay.min(Duration::from_millis(100)))
    }

    #[allow(dead_code, reason = "dispatch uses a watchdog independent of Tokio")]
    pub async fn wait_closed(self) {
        while let Some(delay) = self.poll_interval() {
            tokio::time::sleep(delay).await;
        }
    }
}

fn wall_now() -> Option<Duration> {
    SystemTime::now().duration_since(UNIX_EPOCH).ok()
}

fn monotonic_now() -> Option<Duration> {
    let mut time = MaybeUninit::<libc::timespec>::uninit();
    // SAFETY: clock_gettime initializes the timespec on success.
    unsafe {
        if libc::clock_gettime(libc::CLOCK_MONOTONIC, time.as_mut_ptr()) != 0 {
            return None;
        }
        let time = time.assume_init();
        Some(Duration::new(
            time.tv_sec.try_into().ok()?,
            time.tv_nsec.try_into().ok()?,
        ))
    }
}

pub(super) struct ScopedCredential {
    scope: &'static str,
    token: WipedBuffer,
    expiry: OffsetDateTime,
    budget: Budget,
}

impl fmt::Debug for ScopedCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScopedCredential").finish_non_exhaustive()
    }
}

impl ScopedCredential {
    pub(super) fn new(
        scope: &'static str,
        grant: Grant<'_>,
        budget: Budget,
    ) -> Result<Self, &'static str> {
        let expiry = validate_grant(&grant, budget)?;
        Ok(Self {
            scope,
            token: WipedBuffer(grant.token.as_bytes().into()),
            expiry,
            budget,
        })
    }
}

pub(super) fn validate_grant(
    grant: &Grant<'_>,
    budget: Budget,
) -> Result<OffsetDateTime, &'static str> {
    let expiry = OffsetDateTime::from_unix_timestamp(grant.expires_on).map_err(|_| INVALID)?;
    let expiry_from_epoch = Duration::from_secs(grant.expires_on.try_into().map_err(|_| INVALID)?);
    if !valid_token(grant.token)
        || expiry_from_epoch <= budget.wall
        || expiry_from_epoch > wall_now().ok_or(INVALID)? + MAX_TOKEN_LIFE
    {
        return Err(INVALID);
    }
    Ok(expiry)
}

#[async_trait::async_trait]
impl TokenCredential for ScopedCredential {
    async fn get_token(
        &self,
        scopes: &[&str],
        _options: Option<TokenRequestOptions<'_>>,
    ) -> azure_core::Result<AccessToken> {
        let reject = || {
            azure_core::Error::with_message(ErrorKind::Credential, "held apply credential rejected")
        };
        if scopes != [self.scope]
            || self.budget.remaining().is_none()
            || self.expiry <= OffsetDateTime::now_utc()
        {
            return Err(reject());
        }
        let token = std::str::from_utf8(&self.token.0).map_err(|_| reject())?;
        Ok(AccessToken::new(token.to_owned(), self.expiry))
    }
}

fn valid_token(token: &str) -> bool {
    let mut sections = token.split('.');
    token.len() <= MAX_TOKEN
        && (0..3).all(|_| {
            sections.next().is_some_and(|part| {
                !part.is_empty()
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            })
        })
        && sections.next().is_none()
}

// Wipe the frame and our bearer copies on ordinary drop. Parser, SDK and
// PostgreSQL internals are outside this guarantee; abrupt exit relies on OS
// process teardown. The supervisor must provide UID and swap isolation.
pub(super) struct WipedBuffer(pub(super) Box<[u8]>);

impl Drop for WipedBuffer {
    fn drop(&mut self) {
        for byte in &mut self.0 {
            // SAFETY: the unique reference points to an initialized byte.
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
        atomic::compiler_fence(atomic::Ordering::SeqCst);
    }
}

fn read_frame(
    fd: RawFd,
    timeout: Duration,
    max_frame: usize,
) -> Result<(WipedBuffer, usize), &'static str> {
    if !anonymous_pipe(fd) {
        return Err("P3 held apply credentials require an anonymous stdin pipe");
    }
    // SAFETY: fcntl takes no argument for F_GETFL and an int for F_SETFL.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } != 0 {
        return Err(INVALID);
    }
    let deadline = Instant::now() + timeout;
    let mut frame = WipedBuffer(vec![0; max_frame + 1].into_boxed_slice());
    let mut read = 0;
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|value| !value.is_zero())
            .ok_or(INPUT_TIMEOUT)?;
        let mut poll_fd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: a single valid pollfd is passed for the bounded wait.
        let ready = unsafe { libc::poll(&mut poll_fd, 1, remaining.as_millis() as i32 + 1) };
        if ready < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(INVALID);
        }
        if ready == 0 {
            continue;
        }
        if poll_fd.revents & (libc::POLLIN | libc::POLLHUP) == 0 {
            return Err(INVALID);
        }
        let tail = &mut frame.0[read..];
        // SAFETY: tail is a writable initialized slice of the given length.
        let count = unsafe { libc::read(fd, tail.as_mut_ptr().cast(), tail.len()) };
        if count < 0 {
            match io::Error::last_os_error().kind() {
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock => continue,
                _ => return Err(INVALID),
            }
        }
        if count == 0 {
            if Instant::now() >= deadline {
                return Err(INPUT_TIMEOUT);
            }
            return Ok((frame, read));
        }
        read += count as usize;
        if read > max_frame {
            return Err(INVALID);
        }
    }
}

fn anonymous_pipe(fd: RawFd) -> bool {
    let mut stat = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat initializes the stat on success.
    if unsafe {
        libc::fstat(fd, stat.as_mut_ptr()) != 0
            || stat.assume_init().st_mode & libc::S_IFMT != libc::S_IFIFO
    } {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        let mut fs = MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: fstatfs initializes the statfs on success. Use Linux PIPEFS_MAGIC.
        unsafe { libc::fstatfs(fd, fs.as_mut_ptr()) == 0 && fs.assume_init().f_type == 0x5049_5045 }
    }
    #[cfg(target_os = "macos")]
    {
        let mut path = [0u8; libc::MAXPATHLEN as usize];
        // Darwin's F_GETPATH rejects a valid, non-vnode pipe descriptor with EBADF.
        // SAFETY: F_GETPATH writes at most MAXPATHLEN bytes.
        (unsafe { libc::fcntl(fd, libc::F_GETPATH, path.as_mut_ptr()) == -1 })
            && io::Error::last_os_error().raw_os_error() == Some(libc::EBADF)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        false
    }
}

fn protect_process() -> bool {
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: setrlimit reads the initialized limit, and UID getters take no pointers.
    unsafe {
        let uid = libc::getuid();
        if uid == 0 || uid != libc::geteuid() || libc::setrlimit(libc::RLIMIT_CORE, &limit) != 0 {
            return false;
        }
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: getresuid writes three UIDs; these prctl options take no pointers.
        unsafe {
            let (mut real, mut effective, mut saved) = (0, 0, 0);
            let zero: libc::c_ulong = 0;
            libc::getresuid(&mut real, &mut effective, &mut saved) == 0
                && real == effective
                && real == saved
                && libc::prctl(libc::PR_SET_DUMPABLE, zero, zero, zero, zero) == 0
                && libc::prctl(libc::PR_GET_DUMPABLE, zero, zero, zero, zero) == 0
        }
    }
    #[cfg(target_os = "macos")]
    // SAFETY: PT_DENY_ATTACH ignores the address, PID and data arguments.
    unsafe {
        libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) == 0
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const DB_TOKEN: &str = "synthetic.db.token";
    const BLOB_TOKEN: &str = "synthetic.blob.token";

    fn fixture() -> Value {
        let wall = wall_now().unwrap();
        let mono = monotonic_now().unwrap();
        json!({
            "version": 1,
            "deadline_unix_ms": (wall + Duration::from_secs(30)).as_millis() as u64,
            "deadline_monotonic_ns": (mono + Duration::from_secs(30)).as_nanos() as u64,
            "db": {"token": DB_TOKEN, "expires_on": wall.as_secs() + 600},
            "blob": {"token": BLOB_TOKEN, "expires_on": wall.as_secs() + 601},
        })
    }

    #[test]
    fn one_strict_envelope() {
        let value = fixture();
        let good = value.to_string();
        let mut positional_db = value.clone();
        positional_db["db"] = json!([value["db"]["token"], value["db"]["expires_on"]]);
        assert!(HeldCredentials::decode(good.as_bytes()).is_ok());
        for invalid in [
            format!("{good}{{}}"),
            good.replacen('{', "{\"version\":1,", 1),
            good.replacen("\"db\":{", "\"db\":{\"token\":\"dup.li.cate\",", 1),
            good.replacen("\"db\":{", "\"db\":{\"unexpected\":1,", 1),
            good.replacen('{', "{\"unexpected\":1,", 1),
            good.replace("\"version\":1", "\"version\":2"),
            good.replace(DB_TOKEN, BLOB_TOKEN),
            good.replace(DB_TOKEN, "not-a-jwt"),
            json!([
                value["version"],
                value["deadline_unix_ms"],
                value["deadline_monotonic_ns"],
                value["db"],
                value["blob"],
            ])
            .to_string(),
            positional_db.to_string(),
        ] {
            assert_eq!(
                HeldCredentials::decode(invalid.as_bytes()).err(),
                Some(INVALID)
            );
        }
    }

    #[tokio::test]
    async fn dispatch_accepts_only_the_db_grant() {
        let mut value = fixture();
        assert!(HeldDatabaseCredentials::decode(value.to_string().as_bytes()).is_err());
        value["blob"] = Value::Null;
        assert!(HeldDatabaseCredentials::decode(value.to_string().as_bytes()).is_err());
        value.as_object_mut().unwrap().remove("blob");
        let raw = value.to_string();
        assert!(HeldCredentials::decode(raw.as_bytes()).is_err());
        let mut positional_db = value.clone();
        positional_db["db"] = json!([value["db"]["token"], value["db"]["expires_on"]]);
        for invalid in [
            format!("{raw}{{}}"),
            raw.replacen(
                '{',
                "{\"db\":{\"token\":\"dup.li.cate\",\"expires_on\":1},",
                1,
            ),
            raw.replace("\"version\":1", "\"version\":2"),
            raw.replace(DB_TOKEN, "not-a-jwt"),
            positional_db.to_string(),
        ] {
            assert!(HeldDatabaseCredentials::decode(invalid.as_bytes()).is_err());
        }
        let grant = HeldDatabaseCredentials::decode(raw.as_bytes()).unwrap();
        assert!(grant.budget.check().is_ok());
        assert!(grant.db.get_token(&[BLOB_SCOPE], None).await.is_err());
        assert!(grant.db.get_token(&[DATABASE_SCOPE], None).await.is_ok());
    }

    #[tokio::test]
    async fn exact_scopes_and_provider_expiries() {
        let data = fixture();
        let HeldCredentials { db, raw_reader, .. } =
            HeldCredentials::decode(data.to_string().as_bytes()).expect("valid synthetic fixture");
        for (credential, scope, other, token, field) in [
            (db, DATABASE_SCOPE, BLOB_SCOPE, DB_TOKEN, "db"),
            (raw_reader, BLOB_SCOPE, DATABASE_SCOPE, BLOB_TOKEN, "blob"),
        ] {
            for wrong in [
                &[][..],
                &[other],
                &[scope, scope],
                &["https://storage.azure.com/"],
            ] {
                assert!(credential.get_token(wrong, None).await.is_err());
            }
            let grant = credential.get_token(&[scope], None).await.unwrap();
            assert!(grant.token.secret() == token);
            assert_eq!(
                grant.expires_on.unix_timestamp(),
                data[field]["expires_on"].as_i64().unwrap()
            );
            assert!(!format!("{credential:?} {grant:?}").contains(token));
        }
    }

    #[tokio::test]
    async fn either_clock_or_grant_expiry_fails_closed() {
        let mut data = fixture();
        data["db"]["expires_on"] = json!(data["deadline_unix_ms"].as_u64().unwrap() / 1000);
        assert_eq!(
            HeldCredentials::decode(data.to_string().as_bytes()).err(),
            Some(INVALID)
        );
        let mut data = fixture();
        data["deadline_monotonic_ns"] = json!(0);
        assert_eq!(
            HeldCredentials::decode(data.to_string().as_bytes()).err(),
            Some(DEADLINE)
        );
        let mut data = fixture();
        data["deadline_unix_ms"] = json!(wall_now().unwrap().as_millis() as u64 + 46_000);
        assert_eq!(
            HeldCredentials::decode(data.to_string().as_bytes()).err(),
            Some(DEADLINE)
        );
        let budget = Budget::test_for(Duration::from_secs(10), Duration::from_secs(10));
        let grant = Grant {
            token: DB_TOKEN,
            expires_on: (budget.wall + Duration::from_secs(60)).as_secs() as i64,
        };
        let mut db = ScopedCredential::new(DATABASE_SCOPE, grant, budget).unwrap();
        db.budget.wall = wall_now().unwrap();
        assert!(db.get_token(&[DATABASE_SCOPE], None).await.is_err());
        db.budget = budget;
        db.budget.monotonic = monotonic_now().unwrap();
        assert!(db.get_token(&[DATABASE_SCOPE], None).await.is_err());
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn transport_requires_eof_within_size_and_time_bounds() {
        use std::{io::Write, os::fd::AsRawFd};

        let (reader, mut writer) = io::pipe().unwrap();
        writer.write_all(b"{}").unwrap();
        assert_eq!(
            read_frame(reader.as_raw_fd(), Duration::from_millis(25), MAX_FRAME).err(),
            Some(INPUT_TIMEOUT)
        );
        drop(writer);

        for cap in [MAX_FRAME, MAX_DB_FRAME] {
            let (reader, mut writer) = io::pipe().unwrap();
            let sender = std::thread::spawn(move || {
                writer.write_all(&vec![b'X'; cap + 1]).unwrap();
            });
            assert_eq!(
                read_frame(reader.as_raw_fd(), INPUT_WAIT, cap).err(),
                Some(INVALID)
            );
            sender.join().unwrap();
        }
    }
}
