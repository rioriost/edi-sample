"""Use the approved Blob NIC without re-resolving the account on SDK requests."""

from ipaddress import IPv4Address, IPv4Network
import re
import ssl
from urllib.parse import urlsplit

from evaluate_reconciliation import InvalidInput, require


ACCOUNT = re.compile(r"stp3notice[a-z0-9]{13}")
ENDPOINT_RANGE = IPv4Network("10.76.16.0/27")


def notice_blob_host(account, private_ip):
    require(type(account) is str and ACCOUNT.fullmatch(account), "invalid_notice_blob_target")
    try:
        address = IPv4Address(private_ip)
    except ValueError:
        raise InvalidInput("invalid_notice_blob_target") from None
    require(str(address) == private_ip and ENDPOINT_RANGE.network_address + 4 <= address < ENDPOINT_RANGE.broadcast_address,
            "invalid_notice_blob_target")
    return f"{account}.blob.core.windows.net"


def private_blob_transport(account, private_ip, *, guard=None):
    """Keep canonical SNI, certificate verification, and Host on a numeric IP pool."""
    host = notice_blob_host(account, private_ip)
    from azure.core.pipeline.transport import RequestsTransport
    from requests import Session
    from requests.adapters import HTTPAdapter
    from requests.exceptions import InvalidURL
    from urllib3 import HTTPSConnectionPool

    class GuardedTransport(RequestsTransport):
        def send(self, request, **kwargs):
            if guard is not None:
                guard()
            return super().send(request, **kwargs)

    class PrivateBlobAdapter(HTTPAdapter):
        def __init__(self):
            super().__init__(max_retries=0)
            # Use explicit TLS context so SSLKEYLOGFILE cannot record bearer sessions.
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            self.pool = HTTPSConnectionPool(
                private_ip, 443, assert_hostname=host, server_hostname=host, ssl_context=context,
                ssl_minimum_version=ssl.TLSVersion.TLSv1_2,
            )

        def get_connection_with_tls_context(self, request, verify, proxies=None, cert=None):
            url = urlsplit(request.url)
            if ((url.scheme, url.netloc, url.fragment) != ("https", host, "")
                    or request.headers.get("Host") not in (None, host)
                    or verify is not True or proxies or cert is not None):
                raise InvalidURL("notice Blob transport scope mismatch")
            request.headers["Host"] = host
            return self.pool

        def close(self):
            self.pool.close()
            super().close()

    session = Session()
    session.trust_env = False
    for default in session.adapters.values():
        default.close()
    session.adapters.clear()
    session.mount("https://", PrivateBlobAdapter())
    return GuardedTransport(session=session, use_env_settings=False, connection_timeout=4, read_timeout=4)
