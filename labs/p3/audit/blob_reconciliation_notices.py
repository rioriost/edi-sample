"""Blob data-plane adapter for the candidate dedicated, brokerless notice feed."""

from argparse import ArgumentTypeError

from blob_notice_transport import notice_blob_host, private_blob_transport
from evaluate_reconciliation import InvalidInput, require
from export.export_batch import (
    ETAG, ExportError, azure_blob_container, azure_blob_sink, blob_target, managed_identity, matches,
)
from pull_reconciliation_notices import (
    MAX_RECORD_BYTES, decode_link, link_name, payload, read_feed_page, receive_linked_page,
)
from transfer_reconciliation_notices import publish_next


CONTAINER = "p3-audit-notices"


def notice_blob_target(target):
    require(type(target) is dict and target.keys() == {"account", "ledgerId", "privateIp"},
            "invalid_notice_blob_target")
    try:
        account, ledger = blob_target({key: target[key] for key in ("account", "ledgerId")})
    except ExportError:
        raise InvalidInput("invalid_notice_blob_target") from None
    private_ip = target["privateIp"]
    notice_blob_host(account, private_ip)
    return account, ledger, private_ip


def identity(value):
    require(type(value) is str, "invalid_notice_blob_identity")
    try:
        return managed_identity(value)
    except ArgumentTypeError:
        raise InvalidInput("invalid_notice_blob_identity") from None


def stream_binding(account, ledger, private_ip):
    return f"https://{account}.blob.core.windows.net/{CONTAINER}/{ledger}/#private-ip={private_ip}"


def publisher_scope(target, writer, reader):
    return f"{stream_binding(*target)}&publisher={writer}&readback={reader}"


def monitor_binding(target, monitor):
    return stream_binding(*target), f"entra:{monitor}"


def publish_blob_once(source, journal, target, writer_id, readback_id, as_of, *, guard=None):
    account, ledger, private_ip = notice_blob_target(target)
    writer, reader = identity(writer_id), identity(readback_id)
    require(writer != reader, "invalid_notice_blob_identity")
    bound_target = {"account": account, "ledgerId": ledger}

    def append(previous, notice):
        with azure_blob_sink(bound_target, writer, reader, container_name=CONTAINER,
                             blob_transport=lambda: private_blob_transport(account, private_ip, guard=guard)) as sink:
            sink.publish_named(link_name(previous), payload(notice))

    scope = publisher_scope((account, ledger, private_ip), writer, reader)
    count, more = publish_next(source, journal, scope, as_of, append, guard=guard)
    return {"published": count, "hasMore": more}


def read_blob_page(target, monitor_id, after=None, *, guard=None):
    account, ledger, private_ip = notice_blob_target(target)
    with azure_blob_container(account, identity(monitor_id), container_name=CONTAINER,
                              blob_transport=lambda: private_blob_transport(account, private_ip, guard=guard)) as container:
        from azure.core.exceptions import AzureError, HttpResponseError

        def read(previous):
            try:
                download = container.get_blob_client(f"{ledger}/{link_name(previous)}").download_blob(
                    offset=0, length=MAX_RECORD_BYTES + 1, max_concurrency=1, timeout=5,
                )
                properties = download.properties
                size = download.size
                require(properties.blob_type == "BlockBlob" and matches(ETAG, properties.etag)
                        and type(size) is int and 0 < size <= MAX_RECORD_BYTES, "invalid_notice_feed_record")
                data = download.readall()
                require(len(data) == size, "invalid_notice_feed_record")
            except HttpResponseError as exc:
                if (exc.status_code, getattr(exc, "error_code", None)) == (404, "BlobNotFound"):
                    return None
                raise InvalidInput("notice_blob_read_failed") from None
            except AzureError:
                raise InvalidInput("notice_blob_read_failed") from None
            return decode_link(data, previous)

        return read_feed_page(read, after)


def receive_blob_once(target, monitor_id, destination, clock):
    account, ledger, private_ip = notice_blob_target(target)
    monitor = identity(monitor_id)
    binding = monitor_binding((account, ledger, private_ip), monitor)
    bound_target = {"account": account, "ledgerId": ledger, "privateIp": private_ip}
    return receive_linked_page(destination, binding, clock,
                               lambda after: read_blob_page(bound_target, monitor, after, guard=clock))
