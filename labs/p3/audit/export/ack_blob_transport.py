"""HTTPS data-plane transport for the offline ACK Blob SDK seam."""

from ipaddress import IPv4Address, IPv4Network
import socket
import ssl

from export_batch import ACCOUNT, matches, require


PRIVATE_NETWORKS = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def valid_private_ipv4(value):
    if type(value) is not str:
        return False
    try:
        address = IPv4Address(value)
    except ValueError:
        return False
    return str(address) == value and any(network.network_address < address < network.broadcast_address
                                         for network in PRIVATE_NETWORKS)


def private_blob_transport(account, private_ip, *, before_put=None):
    require(matches(ACCOUNT, account) and valid_private_ipv4(private_ip), "invalid ACK Blob transport target")
    from azure.core.exceptions import ServiceRequestError, ServiceResponseError
    from azure.core.pipeline.transport import RequestsTransport
    from requests import Session
    from requests.adapters import HTTPAdapter
    from requests.exceptions import InvalidURL
    from urllib3 import HTTPSConnectionPool
    from urllib3.connection import HTTPSConnection

    host = f"{account}.blob.core.windows.net"

    def in_scope(request):
        return (request.url.startswith(f"https://{host}/") and "#" not in request.url
                and request.headers.get("Host") in (None, host))

    class DirectConnection(HTTPSConnection):
        def _new_conn(self):
            # As in the joint WORM probe, dial IPv4 directly and check the actual peer.
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                sock.settimeout(self.timeout)
                sock.connect((private_ip, 443))
                if sock.getpeername() != (private_ip, 443):
                    raise OSError("unexpected ACK Blob peer")
                return sock
            except BaseException:
                sock.close()
                raise

    class PrivatePool(HTTPSConnectionPool):
        ConnectionCls = DirectConnection

    class PrivateAdapter(HTTPAdapter):
        def __init__(self):
            super().__init__(max_retries=0)
            # Requests supplies its CA bundle; the TLS handshake also checks the canonical name.
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.hostname_checks_common_name = False
            self.pool = PrivatePool(private_ip, 443, server_hostname=host, ssl_context=context)

        def get_connection(self, *_args, **_kwargs):
            raise InvalidURL("ACK Blob transport requires the pinned adapter API")

        def get_connection_with_tls_context(self, request, verify, proxies=None, cert=None):
            if not in_scope(request) or verify is not True or proxies or cert is not None:
                raise InvalidURL("ACK Blob transport scope mismatch")
            request.headers["Host"] = host
            return self.pool

        def close(self):
            self.pool.close()
            super().close()

    class NoRedirectSession(Session):
        def get_redirect_target(self, _response):
            return None

    class PrivateTransport(RequestsTransport):
        def send(self, request, **options):
            if (not in_scope(request) or options.get("proxies") or options.get("proxy")
                    or options.get("connection_verify", True) is not True or options.get("connection_cert") is not None
                    or any(key in options for key in ("allow_redirects", "server_hostname", "ssl"))):
                raise ServiceRequestError("ACK Blob transport scope mismatch")
            if request.method == "PUT" and before_put is not None:
                before_put()
            response = super().send(request, **options)
            if 300 <= response.status_code < 400 or response.status_code == 401:
                response.internal_response.close()
                raise ServiceResponseError("ACK Blob redirect or authentication challenge refused")
            return response

    session = NoRedirectSession()
    session.trust_env = False
    for default in session.adapters.values():
        default.close()
    session.adapters.clear()
    session.mount("https://", PrivateAdapter())
    return PrivateTransport(session=session, use_env_settings=False, connection_timeout=4, read_timeout=4)
