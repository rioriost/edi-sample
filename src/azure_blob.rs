use crate::{
    Error, RawStore, Tenant,
    domain::MAX_ENVELOPE_BYTES,
    raw::{digest, valid_hash},
};
use azure_core::{
    Bytes, Uuid,
    credentials::TokenCredential,
    error::ErrorKind,
    http::{
        AsyncRawResponse, ClientOptions, HttpClient, Method, Request, RetryOptions, StatusCode,
        Transport, Url, headers::Headers,
    },
};
use azure_identity::{ManagedIdentityCredential, ManagedIdentityCredentialOptions, UserAssignedId};
use azure_storage_blob::{
    BlobClient, BlobContainerClient, BlobContainerClientOptions,
    models::{BlobClientDownloadOptions, BlockBlobClientUploadOptions},
};
use futures_util::StreamExt;
use std::{fmt, future, num::NonZero, sync::Arc, time::Duration};
use tokio::runtime::{Handle, RuntimeFlavor};
use tracing::subscriber::{NoSubscriber, with_default};

const OPERATION_TIMEOUT: Duration = Duration::from_secs(15);

/// Tenant-bound raw storage using an Azure token credential.
///
/// Store and load are synchronous; use them on a Tokio multi-thread runtime's
/// blocking pool, with I/O and time enabled.
pub struct BlobRawStore {
    tenant: Tenant,
    container: BlobContainerClient,
}

impl fmt::Debug for BlobRawStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlobRawStore").finish_non_exhaustive()
    }
}

impl BlobRawStore {
    /// Configure an Azure public-cloud storage account and a managed identity client UUID.
    /// The tenant determines the container; this constructor makes no network requests.
    pub fn new(
        tenant: Tenant,
        account: &str,
        managed_identity_client_id: &str,
    ) -> Result<Self, Error> {
        let endpoint = container_endpoint(tenant, account)?;
        let id = Uuid::parse_str(managed_identity_client_id).map_err(|_| Error::InvalidInput)?;
        if id.is_nil()
            || id.hyphenated().to_string() != managed_identity_client_id.to_ascii_lowercase()
        {
            return Err(Error::InvalidInput);
        }
        with_default(NoSubscriber::default(), || {
            let client_options = blob_client_options()?;
            let credential =
                ManagedIdentityCredential::new(Some(ManagedIdentityCredentialOptions {
                    user_assigned_id: Some(UserAssignedId::ClientId(id.to_string())),
                    client_options: client_options.clone(),
                }))
                .map_err(|_| Error::RawBackend)?;
            Self::with_client_options(tenant, endpoint, credential, client_options)
        })
    }

    /// Configure an Azure public-cloud storage account with only the supplied credential.
    ///
    /// The tenant determines the container the credential must authorize. The SDK
    /// requests `https://storage.azure.com/.default` and may cache the token. This
    /// constructor does not request a token or discover a managed identity.
    /// Provider failures return [`Error::RawBackend`] without falling back.
    pub fn with_token_credential(
        tenant: Tenant,
        account: &str,
        credential: Arc<dyn TokenCredential>,
    ) -> Result<Self, Error> {
        let endpoint = container_endpoint(tenant, account)?;
        with_default(NoSubscriber::default(), || {
            Self::with_client_options(tenant, endpoint, credential, blob_client_options()?)
        })
    }

    fn with_client_options(
        tenant: Tenant,
        endpoint: Url,
        credential: Arc<dyn TokenCredential>,
        client_options: ClientOptions,
    ) -> Result<Self, Error> {
        let container = BlobContainerClient::new(
            endpoint,
            Some(credential),
            Some(BlobContainerClientOptions {
                client_options,
                ..Default::default()
            }),
        )
        .map_err(|_| Error::RawBackend)?;
        Ok(Self { tenant, container })
    }

    fn validate_key(&self, tenant: Tenant, hash: &str) -> Result<(), Error> {
        if self.tenant != tenant {
            return Err(Error::WrongTenant);
        }
        if !valid_hash(hash) {
            return Err(Error::InvalidInput);
        }
        Ok(())
    }
}

impl RawStore for BlobRawStore {
    fn store(&self, tenant: Tenant, hash: &str, bytes: &[u8]) -> Result<(), Error> {
        self.validate_key(tenant, hash)?;
        if bytes.len() > MAX_ENVELOPE_BYTES {
            return Err(Error::InvalidInput);
        }
        verify_hash(hash, bytes)?;
        run(async {
            let blob = self.container.blob_client(hash);
            let options = BlockBlobClientUploadOptions {
                partition_size: NonZero::new(MAX_ENVELOPE_BYTES as u64),
                ..Default::default()
            }
            .if_not_exists();
            match blob
                .block_blob_client()
                .upload(Bytes::copy_from_slice(bytes).into(), Some(options))
                .await
            {
                Ok(_) => Ok(()),
                Err(error) if already_exists(&error) => {
                    if download(&blob).await?.as_slice() == bytes {
                        Ok(())
                    } else {
                        Err(Error::RawMismatch)
                    }
                }
                Err(_) => Err(Error::RawBackend),
            }
        })
    }

    fn load(&self, tenant: Tenant, hash: &str) -> Result<Vec<u8>, Error> {
        self.validate_key(tenant, hash)?;
        run(async {
            let bytes = download(&self.container.blob_client(hash)).await?;
            verify_hash(hash, &bytes)?;
            Ok(bytes)
        })
    }
}

fn blob_client_options() -> Result<ClientOptions, Error> {
    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(OPERATION_TIMEOUT)
        .timeout(OPERATION_TIMEOUT)
        .build()
        .map_err(|_| Error::RawBackend)?;
    Ok(ClientOptions {
        retry: RetryOptions::none(),
        transport: Some(Transport::new(Arc::new(BoundedHttpClient(http)))),
        ..Default::default()
    })
}

fn container_endpoint(tenant: Tenant, account: &str) -> Result<Url, Error> {
    if !(3..=24).contains(&account.len())
        || !account
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Err(Error::InvalidInput);
    }
    let container = match tenant {
        Tenant::A => "raw-a",
        Tenant::B => "raw-b",
    };
    Url::parse(&format!(
        "https://{account}.blob.core.windows.net/{container}"
    ))
    .map_err(|_| Error::InvalidInput)
}

fn verify_hash(hash: &str, bytes: &[u8]) -> Result<(), Error> {
    if digest(bytes) != hash {
        return Err(Error::RawMismatch);
    }
    Ok(())
}

fn run<T>(operation: impl Future<Output = Result<T, Error>>) -> Result<T, Error> {
    let handle = Handle::try_current().map_err(|_| Error::RawBackend)?;
    if handle.runtime_flavor() != RuntimeFlavor::MultiThread {
        return Err(Error::RawBackend);
    }
    // SDK logging can include request URLs and nested errors. Do not forward it.
    with_default(NoSubscriber::default(), || {
        tokio::task::block_in_place(|| {
            handle.block_on(async {
                tokio::time::timeout(OPERATION_TIMEOUT, operation)
                    .await
                    .map_err(|_| Error::RawBackend)?
            })
        })
    })
}

fn already_exists(error: &azure_core::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::HttpResponse { status, error_code: Some(code), .. }
            if matches!((*status, code.as_str()),
                (StatusCode::PreconditionFailed, "ConditionNotMet")
                    | (StatusCode::Conflict, "BlobAlreadyExists"))
    )
}

async fn download(blob: &BlobClient) -> Result<Vec<u8>, Error> {
    let response = blob
        .download(Some(BlobClientDownloadOptions {
            range: Some((0..MAX_ENVELOPE_BYTES as u64).into()),
            partition_size: NonZero::new(MAX_ENVELOPE_BYTES),
            parallel: Some(NonZero::<usize>::MIN),
            ..Default::default()
        }))
        .await
        .map_err(|_| Error::RawBackend)?;
    let length = response
        .properties
        .content_length
        .ok_or(Error::RawBackend)?;
    let total = content_range(&response.headers).map_or(length, |(_, total)| total);
    if total > MAX_ENVELOPE_BYTES as u64 {
        return Err(Error::RawMismatch);
    }
    let mut bytes = vec![0; length as usize];
    let count = response
        .body
        .collect_into(&mut bytes)
        .await
        .map_err(|_| Error::RawBackend)?;
    if count != bytes.len() {
        return Err(Error::RawBackend);
    }
    Ok(bytes)
}

fn content_range(headers: &Headers) -> Option<(u64, u64)> {
    let range = headers.get_optional_str(&"content-range".into())?;
    let (end, total) = range.strip_prefix("bytes 0-")?.split_once('/')?;
    let length = end.parse::<u64>().ok()?.checked_add(1)?;
    Some((length, total.parse().ok()?))
}

struct BoundedHttpClient<T>(T);

impl<T> fmt::Debug for BoundedHttpClient<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundedHttpClient").finish_non_exhaustive()
    }
}

#[async_trait::async_trait]
impl<T: HttpClient> HttpClient for BoundedHttpClient<T> {
    async fn execute_request(&self, request: &Request) -> azure_core::Result<AsyncRawResponse> {
        let (status, headers, body) = self.0.execute_request(request).await?.deconstruct();
        if request.method() == Method::Get && status.is_success() {
            let range = headers.get_optional_str(&"content-range".into());
            if status == StatusCode::PartialContent {
                // Require the full requested range so the SDK never starts a follow-up partition.
                let (length, total) = content_range(&headers)
                    .ok_or_else(|| azure_core::Error::from(ErrorKind::Io))?;
                let declared = headers
                    .get_optional_str(&"content-length".into())
                    .and_then(|value| value.parse::<u64>().ok());
                if length != total.min(MAX_ENVELOPE_BYTES as u64) || declared != Some(length) {
                    return Err(azure_core::Error::from(ErrorKind::Io));
                }
            } else if range.is_some() {
                return Err(azure_core::Error::from(ErrorKind::Io));
            }
        }
        // The SDK may also buffer an error response or fall back to an unranged
        // GET for an empty blob. Cap every response before handing it to the SDK.
        let bounded = body.scan(MAX_ENVELOPE_BYTES, |remaining, chunk| {
            future::ready(Some(chunk.and_then(|chunk| {
                *remaining = remaining
                    .checked_sub(chunk.len())
                    .ok_or_else(|| azure_core::Error::from(ErrorKind::Io))?;
                Ok(chunk)
            })))
        });
        Ok(AsyncRawResponse::new(status, headers, Box::pin(bounded)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use azure_core::{
        credentials::{AccessToken, TokenRequestOptions},
        time::OffsetDateTime,
    };
    use std::{
        collections::VecDeque,
        sync::{
            Mutex,
            atomic::{AtomicUsize, Ordering},
        },
    };

    #[derive(Debug, Default)]
    struct SyntheticCredential {
        reject: bool,
        calls: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl TokenCredential for SyntheticCredential {
        async fn get_token(
            &self,
            scopes: &[&str],
            _options: Option<TokenRequestOptions<'_>>,
        ) -> azure_core::Result<AccessToken> {
            assert_eq!(scopes, &["https://storage.azure.com/.default"]);
            self.calls.fetch_add(1, Ordering::Relaxed);
            if self.reject {
                return Err(ErrorKind::Credential.into());
            }
            Ok(AccessToken::new(
                "synthetic-token",
                OffsetDateTime::from_unix_timestamp(4102444800).unwrap(),
            ))
        }
    }

    struct Responses(Mutex<VecDeque<(Method, AsyncRawResponse)>>);

    impl fmt::Debug for Responses {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("Responses")
        }
    }

    #[async_trait::async_trait]
    impl HttpClient for Responses {
        async fn execute_request(&self, request: &Request) -> azure_core::Result<AsyncRawResponse> {
            let (method, response) = self
                .0
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected request");
            assert_eq!(request.method(), method);
            assert_eq!(request.url().scheme(), "https");
            assert_eq!(
                request.url().host_str(),
                Some("storage1.blob.core.windows.net")
            );
            assert!(request.url().path().starts_with("/raw-b/"));
            assert!(request.url().query().is_none());
            let headers = request.headers();
            assert_eq!(
                headers.get_optional_str(&"authorization".into()),
                Some("Bearer synthetic-token")
            );
            if method == Method::Put {
                assert_eq!(headers.get_optional_str(&"if-none-match".into()), Some("*"));
                assert_eq!(
                    headers.get_optional_str(&"x-ms-blob-type".into()),
                    Some("BlockBlob")
                );
                assert_eq!(
                    headers.get_optional_str(&"content-length".into()),
                    Some("3")
                );
            } else {
                assert_eq!(
                    headers.get_optional_str(&"range".into()),
                    Some("bytes=0-20479")
                );
            }
            Ok(response)
        }
    }

    fn response(status: StatusCode, headers: &[(&str, &str)], bytes: Bytes) -> AsyncRawResponse {
        let mut response_headers = Headers::new();
        for &(name, value) in headers {
            response_headers.insert(name.to_owned(), value.to_owned());
        }
        AsyncRawResponse::from_bytes(status, response_headers, bytes)
    }

    fn test_store(
        responses: impl IntoIterator<Item = (Method, AsyncRawResponse)>,
    ) -> (BlobRawStore, Arc<BoundedHttpClient<Responses>>) {
        test_store_with_credential(responses, Arc::new(SyntheticCredential::default()))
    }

    fn test_store_with_credential(
        responses: impl IntoIterator<Item = (Method, AsyncRawResponse)>,
        credential: Arc<dyn TokenCredential>,
    ) -> (BlobRawStore, Arc<BoundedHttpClient<Responses>>) {
        let http = Arc::new(BoundedHttpClient(Responses(Mutex::new(
            responses.into_iter().collect(),
        ))));
        let store = BlobRawStore::with_client_options(
            Tenant::B,
            container_endpoint(Tenant::B, "storage1").unwrap(),
            credential,
            ClientOptions {
                retry: RetryOptions::none(),
                transport: Some(Transport::new(http.clone())),
                ..Default::default()
            },
        )
        .unwrap();
        (store, http)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn supplied_credential_errors_stop_blob_io() {
        tokio::task::spawn_blocking(|| {
            let credential = Arc::new(SyntheticCredential {
                reject: true,
                ..Default::default()
            });
            let (store, _) = test_store_with_credential([], credential.clone());
            assert_eq!(credential.calls.load(Ordering::Relaxed), 0);
            let hash = digest(b"raw");
            assert!(matches!(
                store.store(Tenant::B, &hash, b"raw"),
                Err(Error::RawBackend)
            ));
            assert!(matches!(
                store.load(Tenant::B, &hash),
                Err(Error::RawBackend)
            ));
            assert_eq!(credential.calls.load(Ordering::Relaxed), 2);
        })
        .await
        .unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn only_specific_existing_blob_responses_trigger_byte_comparison() {
        tokio::task::spawn_blocking(|| {
            for (status, code, existing) in [
                (StatusCode::Created, "", None),
                (
                    StatusCode::PreconditionFailed,
                    "ConditionNotMet",
                    Some(&b"raw"[..]),
                ),
                (StatusCode::Conflict, "BlobAlreadyExists", Some(&b"bad"[..])),
                (StatusCode::Conflict, "BlobImmutableDueToLegalHold", None),
                (StatusCode::PreconditionFailed, "LeaseIdMissing", None),
            ] {
                let mut responses = vec![(
                    Method::Put,
                    response(status, &[("x-ms-error-code", code)], Bytes::new()),
                )];
                if let Some(existing) = existing {
                    responses.push((
                        Method::Get,
                        response(
                            StatusCode::PartialContent,
                            &[("content-range", "bytes 0-2/3"), ("content-length", "3")],
                            Bytes::from_static(existing),
                        ),
                    ));
                }
                let (store, requests) = test_store(responses);
                let result = store.store(Tenant::B, &digest(b"raw"), b"raw");
                match (status, existing) {
                    (StatusCode::Created, _) | (_, Some(b"raw")) => assert!(result.is_ok()),
                    (_, Some(_)) => assert!(matches!(result, Err(Error::RawMismatch))),
                    _ => assert!(matches!(result, Err(Error::RawBackend))),
                }
                assert!(requests.0.0.lock().unwrap().is_empty());
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn ranged_read_rejects_truncation_oversize_and_wrong_hash() {
        tokio::task::spawn_blocking(|| {
            let raw = vec![b'a'; MAX_ENVELOPE_BYTES];
            let hash = digest(&raw);
            for (range, bytes) in [
                ("bytes 0-20479/20480", raw.clone()),
                ("bytes 0-20479/20481", raw.clone()),
                ("bytes 0-20479/20480", vec![b'b'; MAX_ENVELOPE_BYTES]),
                ("bytes 0-20479/20480", vec![b'a'; MAX_ENVELOPE_BYTES + 1]),
                ("bytes 0-20478/20480", raw.clone()),
            ] {
                let valid = bytes == raw && range == "bytes 0-20479/20480";
                let (store, requests) = test_store([(
                    Method::Get,
                    response(
                        StatusCode::PartialContent,
                        &[("content-range", range), ("content-length", "20480")],
                        bytes.into(),
                    ),
                )]);
                let result = store.load(Tenant::B, &hash);
                if valid {
                    assert_eq!(result.unwrap(), raw);
                } else {
                    assert!(result.is_err());
                }
                assert!(requests.0.0.lock().unwrap().is_empty());
            }
        })
        .await
        .unwrap();
    }

    #[test]
    fn invalid_scope_keys_and_client_configuration_fail_before_io() {
        let (store, _) = test_store([]);
        assert!(matches!(
            store.load(Tenant::A, &digest(b"raw")),
            Err(Error::WrongTenant)
        ));
        assert!(matches!(
            store.load(Tenant::B, "../raw-a"),
            Err(Error::InvalidInput)
        ));
        assert!(matches!(
            store.store(Tenant::B, &digest(b"raw"), b"bad"),
            Err(Error::RawMismatch)
        ));
        assert!(matches!(
            store.store(Tenant::B, &digest(b"raw"), &[0; MAX_ENVELOPE_BYTES + 1]),
            Err(Error::InvalidInput)
        ));
        assert!(matches!(
            BlobRawStore::new(Tenant::A, "abc.evil.example", "invalid"),
            Err(Error::InvalidInput)
        ));
        assert!(matches!(
            BlobRawStore::new(Tenant::A, "storage1", ""),
            Err(Error::InvalidInput)
        ));
        let credential = Arc::new(SyntheticCredential::default());
        assert!(matches!(
            BlobRawStore::with_token_credential(Tenant::B, "abc.evil.example", credential.clone()),
            Err(Error::InvalidInput)
        ));
        let explicit =
            BlobRawStore::with_token_credential(Tenant::B, "storage1", credential.clone()).unwrap();
        assert!(matches!(
            explicit.load(Tenant::A, &digest(b"raw")),
            Err(Error::WrongTenant)
        ));
        assert_eq!(credential.calls.load(Ordering::Relaxed), 0);
        assert_eq!(
            container_endpoint(Tenant::A, "storage1").unwrap().path(),
            "/raw-a"
        );
        assert!(matches!(
            store.load(Tenant::B, &digest(b"raw")),
            Err(Error::RawBackend)
        ));
    }
}
