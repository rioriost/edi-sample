"""Private, read-only SQL supplier for separately preflighted EDI HA credentials."""

import math
import os
from pathlib import Path
import re
import subprocess
import time

from arm_observer import SUBSCRIPTION
from azure_reads import ReadError, validate_config
from inventory import sql_inventory, sql_statement
from p2_evidence import Evidence, P2, fixture_key
from watch import MAX_ATTEMPTS, SCOPE, Rejected, check, decode, evidence_directory, object_fields, plan_for, utc_now


TLS13 = re.compile(rb"SSL connection \(protocol: (TLSv1\.3), cipher: [A-Za-z0-9_-]+, compression: off"
                   rb"(?:, ALPN: [a-z0-9-]+)?\)")


def observation_cutoff(start, finish, limit, orders, deadline):
    check(type(orders) is int and 0 <= orders <= MAX_ATTEMPTS, "sql-count")
    check(type(deadline) in (float, int) and math.isfinite(deadline), "sql-deadline")
    now = utc_now()
    check(start <= now < finish, "sql-window")
    return min(deadline, time.monotonic() + min(limit, (finish - now).total_seconds()))


def checked_observation(raw, writer, p2, run_id, orders, *, current, observer):
    result = decode(raw)
    object_fields(result, "session", "tables")
    session = result["session"]
    check(isinstance(session, dict) and "tls" not in session, "sql-session")
    session["tls"] = "TLSv1.3"
    snapshots = sql_inventory(result, p2, run_id, current=current, observer=observer)
    check(list(snapshots) == [fixture_key(run_id, i) for i in range(1, orders + 1)], "sql-count")
    return {"writer": writer.copy(), "db_tls": "TLSv1.3", "result": result}, snapshots


class SqlReads:
    def __init__(self, plan_raw, cfg, ca, work, token):
        """Bind the plan, private address, pinned CA and approved Entra token.

        The coordinator must bind token claims to Azure and verify approved
        private routing, guest runtime, and role access before instantiation.
        No refresh, writes, retries, or arbitrary query input are accepted.
        """
        try:
            validate_config(cfg)
            plan, (self.start, _, self.finish), self.writer = plan_for(plan_raw, cfg)
            check(plan["version"] == 1, "legacy-sql-plan")
            check(SCOPE.fullmatch(plan["cluster_id"])[2] == SUBSCRIPTION and os.geteuid() == 0, "sql-lab-scope")
            work, ca = Path(work), Path(ca)
            check(work.is_absolute(), "sql-work")
            with evidence_directory(work):
                check(not any(os.path.lexists(work / name) for name in ("no-client-cert", "no-client-key")), "sql-work")
            P2.verify_ca(ca)
            self.p2 = Evidence(cfg["tenant"])
            self.run_id = plan["run_id"]
            self.limit = plan["sample_limit_s"]
            self.sql = P2.Sql(cfg, ca, work, token)
            self.sql.env.update({
                "HOME": "/nonexistent",
                "PGSSLMINPROTOCOLVERSION": "TLSv1.3",
                "PGSSLMAXPROTOCOLVERSION": "TLSv1.3",
                "PGAPPNAME": "edi-p3-edi-ha-reader",
                "PGCONNECT_TIMEOUT": "5",
                "PGOPTIONS": ("-c default_transaction_read_only=on -c search_path=pg_catalog "
                              "-c statement_timeout=6000 -c lock_timeout=1500"),
            })
        except (ReadError, P2.Failure, OSError, ValueError, TypeError, KeyError):
            raise Rejected("sql-config") from None

    def observe(self, orders, *, current=None, deadline):
        """Require exactly `orders` contiguous visible fixtures, no key-filter.

        `current` may pin `(generated_key, "absent"|"pending"|"applied")`.
        An absent key must be next after the complete prefix. Pending/applied
        means the last member, with no egress yet. Without `current` only
        fully reconciled SQL rows are accepted. `deadline` is monotonic.
        """
        until = observation_cutoff(self.start, self.finish, self.limit, orders, deadline)
        remaining = until - time.monotonic()
        check(remaining > 0, "sql-deadline")
        # HorizonDB can terminate TLS at the proxy, so attest the client connection, not the backend leg.
        statement = (f"\\conninfo\nBEGIN REPEATABLE READ READ ONLY; SET LOCAL edi.tenant_id = '{self.p2.role}';\n"
                     f"{sql_statement()}; ROLLBACK;\n")
        try:
            code, out, err = P2.command(
                [self.sql.psql, "-XwqAt", "-v", "ON_ERROR_STOP=1", "-f", "-"], self.sql.work,
                stdin=statement.encode("ascii"), env=self.sql.env, timeout=remaining,
            )
            check(code == 0 and not err and time.monotonic() < until, "sql-observe")
            peer = (f'You are connected to database "edi_p2" as user "{self.p2.role}" on host '
                    f'"{self.writer["fqdn"]}" (address "{self.writer["ip"]}") at port "5432".').encode("ascii")
            lines = out.splitlines()
            check(len(lines) == 3 and lines[0] == peer, "sql-transport")
            check(TLS13.fullmatch(lines[1]) is not None, "sql-transport")
            return checked_observation(lines[2], self.writer, self.p2, self.run_id, orders,
                                       current=current, observer=False)
        except (P2.Failure, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
            raise Rejected("sql-observe") from None
