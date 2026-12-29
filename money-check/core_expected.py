# SPDX-License-Identifier: Apache-2.0
"""The core expected side of money-check: the ledger and the expected holds both come from the core, so the check runs
with no OMS.

Two read-only reads, each its own process, both from core-bridge.jar (its sha256 checked against the one named):

  ledger   ``java -jar core-bridge.jar dump`` (a TOOL key): balances, per-order holds, as they were at one
           log position, and the markers of that position.
  orders   ``java -jar core-bridge.jar order-dump`` (an ADMIN key): the core's own order snapshot for every user
           (RequestOrderSnapshot, userId 0), every page.

Both answers are read strictly: a key that is not the program's, a missing key or a value that is not an integer
where one is due is an operational error, never a judged state.

Stability is defined by content, not by a marker: the tool reads dump, orders, funding, dump, orders, funding and judges
only when both dumps are equal, both order snapshots are equal and both funding reads are equal (the markers
consumePosition and lastAppliedTradeId move with the ME feed and not with a create, a cancel, an amend or a deposit, and
the log position moves without any of them, so they cannot stand for the content). The funding source is read inside that window, so a deposit that lands next to the
reads moves one of the three and is never judged against a dump of another instant. Otherwise the attempt is UNSTABLE
and the tool waits and reads again, up to its retries; it never reports a mismatch from two different instants.

An exchange that trades all the time never gives two equal reads, so from the second attempt on the sweep is also judged
by position (sweep_moving, ``judged_by`` "position"): the balances of one dump are the core's at one log position, and
its journalSeq is the money journal's position there. The deposits and withdrawals are summed up to that position. An
attempt whose dump found no single position counts and is not judged. Settlements move money between accounts and never change an asset's total, so
conservation and non_negativity are exact while trading runs. The hold checks judge the orders and balances that stood
still around the read and count the others (PARTIAL). A difference is reported only when three attempts in a row show it.

The invariants, each exact for every user:
  conservation     per asset, the sum of available + locked equals deposits - withdrawals of the core's own money
                   history (the money projector's money_journal, read over a PostgreSQL connection, or a funding file
                   written from it). The money history is judged only when it is at the core's money journal head
                   (core_journal_seq of --core-metrics): behind the head, or with no head read, it is INDETERMINATE.
                   A funding file carries no journal position: the caller answers for its instant.
                   A money history that age retention has cut (the projector's money_history_prune_v2) keeps the sums
                   of the deleted deposits and withdrawals in money_journal_pruned_totals: they are read in the same
                   statement as the stored rows and added, so the result is the same before and after a delete, and
                   the check says how many movements below which journal seq come from those totals. A history cut
                   without totals (money_journal_pruned.totals_unknown_through > 0) is INDETERMINATE.
                   A money history that an operator began at journal seq N, the movements below it being lost
                   (money_history_start), is INDETERMINATE until the core's totals of one later movement were accepted
                   (money_history_start_totals: what the core held right before N). From then on it is judged, to the
                   last unit, as amount at the start + deposits - withdrawals; a difference older than the accepted
                   totals cannot be found by anybody, so every such answer says before which time nothing is proven
  locked_vs_holds  locked equals the sum of the core's hold entries per user and asset
  holds_live       every hold belongs to a live order of the same user and hold asset (else: a residual hold)
  order_holds      every live order has a hold, and it equals the value recomputed from the order's fields:
                   SELL remaining quantity; BUY of a priced type with nothing filled price x remaining (floored, as the
                   core's FixedPoint.multiply); BUY with fills: between price x remaining and the order's hold amount
                   (a fill below the limit leaves the price improvement held until the order ends, so only the floor is
                   exact); a price-less BUY (market, stop loss, trailing stop) its own hold amount less nothing it
                   cannot see: judged as "at most the hold amount"
  zero_holds       the named users (the simulator's own) hold nothing at all
  non_negativity   no available and no locked below zero
  core_counters    core_pending_commands and core_release_backlog are 0 on every member (--core-metrics; not read:
                   INDETERMINATE)

A check that could not be judged is INDETERMINATE, and one such check makes the whole sweep INDETERMINATE (exit 4):
the status is OK and the exit code 0 only when every check was judged and passed.

This compares the core with itself and with the tool's recomputation. It is weaker than the fixture oracle, which
anchors on the client's own request log. Every check is exact at a quiesce point; while trading runs, conservation and
non_negativity are, and the hold checks cover what stood still.
"""
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import time
import urllib.request

STATEMENT = ("money-check compares the core with itself and with its own recomputation of each hold; it is not the "
             "fixture oracle (which anchors on the client's request log) and it is exact only at a quiesce point")
STATEMENT_MOVING = ("money-check compared the core's balances with its money history at one journal position while trading "
                    "went on; the hold checks cover the orders and balances that stood still around the read")
SCALE = 10 ** 8
# The names order-dump prints are the core schema's (money-schema.xml); any other name is refused, never guessed
ORDER_STATUSES = {"NEW", "PARTIALLY_FILLED", "FILLED", "CANCELLED", "REJECTED", "EXPIRED", "PENDING_NEW",
                  "PENDING_TRIGGER", "PENDING_CANCEL", "PENDING_REPLACE"}
ORDER_SIDES = {"BUY", "SELL"}
ORDER_TYPES = {"LIMIT", "MARKET", "LIMIT_MAKER", "STOP_LOSS", "STOP_LIMIT", "TRAILING_STOP", "ICEBERG"}
ORDER_TIFS = {"GTC", "IOC", "FOK", "GTD"}
TERMINAL = {"FILLED", "CANCELLED", "REJECTED", "EXPIRED"}
PRICED = {"LIMIT", "LIMIT_MAKER", "ICEBERG", "STOP_LIMIT"}
# The keys of the two programs' answers: exactly these, no more and no fewer
DUMP_POSITIONS = ("consumePosition", "lastAppliedTradeId", "journalSeq", "asOfLogPosition", "ledgerChangedAt")
DUMP_KEYS = {"balances", "holds", *DUMP_POSITIONS}
BALANCE_KEYS = {"userId", "assetId", "available", "locked"}
HOLD_KEYS = {"orderId", "userId", "assetId", "remaining"}
ORDER_DUMP_KEYS = {"pages", "count", "asOfLogPosition", "orders"}
ORDER_KEYS = {"order", "user", "market", "status", "side", "type", "tif", "price", "quantity", "filled", "remaining",
              "stop_price", "display_qty", "expires_at_us", "hold_asset", "hold_amount", "me_order_id", "hidden_qty",
              "slice_seq", "budget"}
ORDER_NAMES = {"status": ORDER_STATUSES, "side": ORDER_SIDES, "type": ORDER_TYPES, "tif": ORDER_TIFS}
TIMEOUT_TEXT = "CoreDump timeout"
DUMP_NOT_SETTLED = 5     # CoreDump: pages came, but money moved faster than one position could be read
# The exit codes of a core sweep (1 is the operational error, 64 the usage error, both raised by money_check.py)
EXIT_OK, EXIT_VIOLATED, EXIT_UNSTABLE, EXIT_INDETERMINATE = 0, 2, 3, 4
UNSTABLE_TEXT = "the dump, the order snapshot or the funding source changed between two reads"
# The environment keys money_check reads, each with its default: the only ones (the package manifest lists them)
# Judging while trading runs: attempts that must show a difference in a row before it is reported, and the longest wait
# for the money history to reach the position of the dump
CONFIRM_ATTEMPTS, HISTORY_WAIT_S, HISTORY_POLL_S = 3, 30, 0.5
SETTINGS = {"MONEY_CHECK_STABLE_RETRIES": 5, "MONEY_CHECK_STABLE_WAIT_MS": 1000}
# The core money schema the names above are taken from (ORDER_STATUSES, ORDER_SIDES, ORDER_TYPES, ORDER_TIFS):
# money-schema.xml of openexch/core at this git blob. The tests read that file and compare its sha256, its version and
# its enum names with these.
MONEY_SCHEMA = {"repo": "openexch/core", "path": "core-common/src/main/resources/sbe/money-schema.xml",
                "blob": "ca056c1dd0238a95ce903dc07762cea9f07447da",
                "sha256": "36bc1b0de6f4f8866076c859d72e194775d79ebccb672b2047f5df92e1382ccf", "version": 15}
# What this checker serves and reads, as the package manifest states it (money_check.py --describe). A requires entry is
# the inclusive range of versions of an interface the readers in this file accept.
PROVIDES = {"market-catalog": 1}            # judges an installed catalog (money_catalog, CATALOG_COUNTERS)
REQUIRES = {
    "money-wire": (MONEY_SCHEMA["version"], MONEY_SCHEMA["version"]),   # the order names order-dump prints
    "bridge-cli": (2, 2),                   # core-bridge.jar dump and order-dump: DUMP_KEYS, ORDER_DUMP_KEYS, ORDER_KEYS
    "engine-http": (1, 1),                  # the core members' /metrics series: COUNTER_SERIES
    "money-read-db": (2, 2),                # the money projector's money_journal, money_journal_pruned(_totals), money_catalog
}
# The JVM options every Aeron client on Java 21 needs (Agrona's buffers and Aeron's channels reach into the JDK)
JVM_FLAGS = ["--add-opens", "java.base/jdk.internal.misc=ALL-UNNAMED", "--add-opens", "java.base/sun.nio.ch=ALL-UNNAMED",
             "--add-opens", "java.base/java.nio=ALL-UNNAMED"]


class OperationalError(RuntimeError):
    """Exit 1: the core could not be read (never clean, never broken)."""


class NotSettled(RuntimeError):
    """A dump that found no single position: the attempt is UNSTABLE, and the read is repeated."""


# --------------------------------------------------------------------------- the programs

SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")


def _private_copy(src, workdir):
    """Copies src into workdir (a 0700 directory of this user) as a new 0600 file and answers (path, sha256 of the
    bytes copied): the copy is what runs, so a file swapped at src after the hash never does."""
    st = os.lstat(workdir)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o700:
        raise OperationalError(f"{workdir} is not a 0700 directory of this user")
    dst = os.path.join(workdir, "core-bridge.jar")
    h = hashlib.sha256()
    with open(src, "rb") as fin:
        fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as fout:
                for chunk in iter(lambda: fin.read(1 << 20), b""):
                    h.update(chunk)
                    fout.write(chunk)
        except BaseException:
            os.unlink(dst)
            raise
    return dst, h.hexdigest()


def bridge_programs(jar, sha256, workdir, java=("java", *JVM_FLAGS)):
    """(dump argv, order-dump argv) of a private copy of core-bridge.jar at ``jar`` in ``workdir`` (0700), after the
    copy's bytes hash to ``sha256``; anything missing or other bytes refuse (exit 1). Both reads run the copy."""
    if not jar:
        raise OperationalError("money_check needs --core-bridge-jar: both reads run from core-bridge.jar")
    if not SHA256_HEX.match(sha256 or ""):
        raise OperationalError("money_check needs --core-bridge-sha256: the jar's sha256, 64 lowercase hex")
    try:
        copy, digest = _private_copy(jar, workdir)
    except OSError as e:
        raise OperationalError(f"--core-bridge-jar {jar} could not be copied: {e}")
    if digest != sha256:
        os.unlink(copy)
        raise OperationalError(f"--core-bridge-jar {jar} hashes to {digest}, not the named {sha256}")
    return [*java, "-jar", copy, "dump"], [*java, "-jar", copy, "order-dump"]


def _int(v, what):
    """An integer of a program's answer: a JSON number without a fraction (never a bool, a string or a float)."""
    if type(v) is not int:
        raise OperationalError(f"{what} is {v!r}, not an integer")
    return v


def _keys(doc, want, what):
    if not isinstance(doc, dict):
        raise OperationalError(f"{what} is not an object")
    if set(doc) != want:
        extra, missing = sorted(set(doc) - want), sorted(want - set(doc))
        raise OperationalError(f"{what} has keys it should not ({extra}) or lacks keys ({missing})")
    return doc


def _unique_keys(pairs):
    """object_pairs_hook: an object naming a key twice is refused (which value is meant is not known)."""
    seen = {}
    for k, v in pairs:
        if k in seen:
            raise ValueError(f"the key {k!r} appears twice in one object")
        seen[k] = v
    return seen


def strict_json(text):
    """json.loads with duplicate keys refused."""
    return json.loads(text, object_pairs_hook=_unique_keys)


def _one_document(stdout, what):
    """The one JSON line a program prints: anything else on stdout is not understood."""
    lines = [l for l in (stdout or "").splitlines() if l.strip()]
    if len(lines) != 1:
        raise OperationalError(f"{what} printed {len(lines)} lines, not one JSON document")
    try:
        return strict_json(lines[0])
    except ValueError as e:
        raise OperationalError(f"{what} stdout was not JSON: {e}")


def _no_repeats(rows, key, what):
    """Refuses rows that repeat a key: the dump names each once, so a repeat is a read that cannot be trusted."""
    seen = set()
    for r in rows:
        k = key(r)
        if k in seen:
            raise OperationalError(f"{what} {k} appears twice in one read")
        seen.add(k)
    return rows


def read_key(path, what):
    """One credential file (keyId:CLASS:secretHex), readable by its owner only."""
    if not path:
        raise OperationalError(f"money_check needs {what}")
    try:
        st = os.stat(path)
        with open(path) as fh:
            value = fh.read().strip()
    except OSError as e:
        raise OperationalError(f"{what} {path}: {e}")
    if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise OperationalError(f"{what} {path} is readable by others (mode {oct(st.st_mode & 0o777)}); chmod 600 it")
    if value.count(":") != 2:
        raise OperationalError(f"{what} {path} does not hold keyId:CLASS:secretHex")
    return value


# --------------------------------------------------------------------------- the two reads

# The embedded driver directories of the two read programs, by the child's pid (dump, order-dump)
CHILD_DRIVER_DIRS = ("/dev/shm/aeron-aedump-{pid}", "/dev/shm/aeron-aeorders-{pid}")


def run_child(argv, capture_output=True, text=True, timeout=None, env=None):
    """subprocess.run for one read program. A program killed at the bound cannot delete its own embedded driver
    directory, so this removes the one its pid names (it never touches another process's directory)."""
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=text, env=env)
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        for pattern in CHILD_DRIVER_DIRS:
            shutil.rmtree(pattern.format(pid=proc.pid), ignore_errors=True)
        raise
    return subprocess.CompletedProcess(argv, proc.returncode, out, err)


class CoreReader:
    """Runs the two reads. ``run`` is run_child (a test passes a fake)."""

    def __init__(self, dump_argv, probe_argv, env, timeout, run=run_child):
        self.dump_argv, self.probe_argv, self.env, self.timeout, self.run = dump_argv, probe_argv, env, timeout, run

    def _proc(self, argv, extra):
        env = dict(os.environ)
        env.update(self.env["common"])
        env.update(extra)
        try:
            return self.run(argv, capture_output=True, text=True, timeout=self.timeout, env=env)
        except subprocess.TimeoutExpired:
            return None

    def dump(self):
        p = self._proc(self.dump_argv, self.env["dump"])
        if p is None:
            raise OperationalError(f"{TIMEOUT_TEXT}: no answer within --core-timeout {self.timeout} s")
        if p.returncode == 3:
            # CoreDump's own exit 3 is its 30 s snapshot deadline: an operational error here, never UNSTABLE
            raise OperationalError(f"{TIMEOUT_TEXT}: CoreDump exit 3 (no complete snapshot before its deadline: is there "
                                   f"a core leader?) {p.stderr.strip()[-300:]}")
        if p.returncode == DUMP_NOT_SETTLED:
            raise NotSettled(p.stderr.strip()[-300:])
        if p.returncode != 0:
            raise OperationalError(f"CoreDump exited {p.returncode}: {p.stderr.strip()[:400]}")
        doc = _keys(_one_document(p.stdout, "CoreDump"), DUMP_KEYS, "CoreDump's answer")
        if not isinstance(doc["balances"], list) or not isinstance(doc["holds"], list):
            raise OperationalError("CoreDump's balances and holds must be lists")
        balances = [tuple(_int(_keys(b, BALANCE_KEYS, "a CoreDump balance")[k], f"balance {k}")
                          for k in ("userId", "assetId", "available", "locked")) for b in doc["balances"]]
        holds = [tuple(_int(_keys(h, HOLD_KEYS, "a CoreDump hold")[k], f"hold {k}")
                       for k in ("orderId", "userId", "assetId", "remaining")) for h in doc["holds"]]
        _no_repeats(balances, lambda b: (b[0], b[1]), "CoreDump balance (user, asset)")
        _no_repeats(holds, lambda h: (h[0], h[1], h[2]), "CoreDump hold (order, user, asset)")
        return {"balances": sorted(balances), "holds": sorted(holds),
                "markers": {k: _int(doc[k], k) for k in DUMP_POSITIONS}}

    def orders(self):
        p = self._proc(self.probe_argv, self.env["probe"])
        if p is None:
            raise OperationalError(f"order snapshot timeout: no answer within --core-timeout {self.timeout} s")
        if p.returncode == 3:
            raise OperationalError("order snapshot timeout: order-dump got no complete answer before its deadline")
        if p.returncode != 0:
            # 4: the core refused the snapshot (not an ADMIN key) or answered a value order-dump cannot name
            raise OperationalError(f"order-dump exited {p.returncode}: {(p.stderr or '').strip()[-400:]}")
        doc = _keys(_one_document(p.stdout, "order-dump"), ORDER_DUMP_KEYS, "order-dump's answer")
        for k in ("pages", "count", "asOfLogPosition"):
            _int(doc[k], f"order-dump {k}")
        if not isinstance(doc["orders"], list) or doc["count"] != len(doc["orders"]):
            raise OperationalError(f"order-dump says count {doc['count']} and carries "
                                   f"{len(doc['orders']) if isinstance(doc['orders'], list) else 'no list of'} orders")
        for o in doc["orders"]:
            _keys(o, ORDER_KEYS, "an order-dump order")
            for k in ORDER_KEYS:
                if k in ORDER_NAMES:
                    if not isinstance(o[k], str) or o[k] not in ORDER_NAMES[k]:
                        raise OperationalError(f"order {o.get('order')} {k} is {o[k]!r}, not one of the core schema's "
                                               f"names {sorted(ORDER_NAMES[k])}")
                else:
                    _int(o[k], f"order {o.get('order')} {k}")
        _no_repeats(doc["orders"], lambda o: o["order"], "order-dump order")
        return sorted((json.dumps(o, sort_keys=True) for o in doc["orders"]))


def content_stable(d1, o1, d2, o2):
    """Both dumps equal and both order snapshots equal: the content, never the markers."""
    return d1["balances"] == d2["balances"] and d1["holds"] == d2["holds"] and o1 == o2


def markers_stable(d1, o1, d2, o2):
    """The reduced check (a control only): the CoreDump markers alone."""
    return d1["markers"] == d2["markers"]


def stable_read(reader, retries, wait_ms, sleep=time.sleep, stable=content_stable, log=None, funding_source=None,
                counters_source=None, moving=None):
    """(dump, orders, funding, attempts) of the first stable attempt, or (None, None, None, attempts) after ``retries``
    attempts. The funding source is read inside the window, after each dump and order snapshot, and both reads must be
    equal: the funding judged is the funding of the instant of the dump (``funding`` is None with no source).
    ``moving`` is called with every attempt that is not stable, (d1, o1, before, d2, after, o2) with the core's counters
    read just before and just after d2, and ends the reads when it answers True."""
    attempts = []
    read_funding = funding_source or (lambda: None)
    for n in range(1, retries + 1):
        try:
            d1, o1, f1 = reader.dump(), reader.orders(), read_funding()
            before = counters_source() if moving else None
            d2 = reader.dump()
            after = counters_source() if moving else None
            o2, f2 = reader.orders(), read_funding()
            settled = True
            ok = stable(d1, o1, d2, o2) and f1 == f2
            attempts.append({"attempt": n, "stable": ok, "markers": [d1["markers"], d2["markers"]]})
        except NotSettled as e:
            ok = settled = False
            attempts.append({"attempt": n, "stable": False, "markers": [], "not_settled": str(e)})
        if ok:
            return d2, o2, f2, attempts
        if log:
            log(f"UNSTABLE: {UNSTABLE_TEXT} (attempt {n} of {retries})")
        if moving and settled and moving(n, d1, o1, before, d2, after, o2):
            return None, None, None, attempts
        if n < retries:
            sleep(wait_ms / 1000)
    return None, None, None, attempts


# --------------------------------------------------------------------------- funding source

HISTORY_PROBE_SQL = ("SELECT (to_regclass('money_journal_pruned') IS NOT NULL "
                     "AND to_regclass('money_journal_pruned_totals') IS NOT NULL)::int "
                     "+ 2 * (to_regclass('money_catalog') IS NOT NULL)::int "
                     "+ 4 * (to_regclass('money_history_start') IS NOT NULL "
                     "AND to_regclass('money_history_start_totals') IS NOT NULL)::int")
# The journal primary key is a dense sequence. Endpoints alone miss holes
# inside the retained interval, including offsetting deposits and withdrawals.
HISTORY_CATALOG_SQL = (" UNION ALL SELECT 'C', genesis_id, asset_count, "
                       "(SELECT count(*) FROM money_journal), 0 FROM money_catalog")
# One statement, one snapshot: the stored deposits and withdrawals (J), the head (H), the first stored journal seq (N)
# and, on a schema with age retention, the sums of the deleted ones (T) and the retention mark (M). Whether the schema
# has the retention tables is a statement of its own before it (a statement cannot name a table that may not exist);
# tables do not come and go between the two. A delete moves rows from J to T in one
# transaction, so J + T of one snapshot is the whole history whenever it is read.
HISTORY_SQL = ("SELECT 'J', asset_id, movement_type, COALESCE(sum(amount), 0), count(*) FROM money_journal "
               "WHERE movement_type IN (2, 3) GROUP BY 2, 3 "
               "UNION ALL SELECT 'H', COALESCE(max(journal_seq), 0), 0, 0, 0 FROM money_journal "
               "UNION ALL SELECT 'N', COALESCE(min(journal_seq), 0), 0, 0, 0 FROM money_journal")
HISTORY_PRUNED_SQL = (" UNION ALL SELECT 'T', asset_id, movement_type, amount, movements FROM money_journal_pruned_totals "
                      "WHERE movement_type IN (2, 3) "
                      "UNION ALL SELECT 'M', through_seq, totals_unknown_through, 0, 0 FROM money_journal_pruned")
# A history that does not begin at the first movement: where it begins (S), its genesis and time (B) and, per asset, what
# the core held right before it (O), written when an operator accepted the core's totals as of totals_seq.
HISTORY_START_SQL = (" UNION ALL SELECT 'S', first_seq, COALESCE(totals_seq, 0), COALESCE(totals_time_us, 0), 0 "
                     "FROM money_history_start "
                     "UNION ALL SELECT 'B', genesis_id, 0, first_time_us, 0 FROM money_history_start "
                     "UNION ALL SELECT 'O', asset_id, 0, amount, 0 FROM money_history_start_totals")


def _history_psql(dsn, psql, run, timeout, sql):
    try:
        p = run([psql, dsn, "-X", "-q", "-A", "-t", "-F", ",", "-v", "ON_ERROR_STOP=1", "-c", sql],
                capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise OperationalError(f"money history unreadable: {e}")
    if p.returncode != 0:
        raise OperationalError(f"money history unreadable: {p.stderr.strip()[-300:]}")
    return p.stdout


def _history_sql_through(low, high):
    """HISTORY_SQL with the deposits and withdrawals up to journal seq ``high`` only, and one row W per asset with a
    deposit or withdrawal above ``low`` and not above ``high``."""
    marker = "WHERE movement_type IN (2, 3) GROUP BY 2, 3 "
    if HISTORY_SQL.count(marker) != 1:
        raise AssertionError("HISTORY_SQL changed: the window has no place")
    return (HISTORY_SQL.replace(marker, f"WHERE movement_type IN (2, 3) AND journal_seq <= {int(high)} GROUP BY 2, 3 ")
            + f" UNION ALL SELECT 'W', asset_id, 0, 0, count(*) FROM money_journal WHERE movement_type IN (2, 3) "
              f"AND journal_seq > {int(low)} AND journal_seq <= {int(high)} GROUP BY 2")


def funding_at(read, low, high, head, sleep=time.sleep, wait_s=HISTORY_WAIT_S):
    """(funding, assets that moved) of the money history up to journal seq ``high``, once the history has reached the
    core's ``head`` or ``wait_s`` passed (then it is behind, and judge says so). ``read(window, moved)`` is
    funding_from_history of the source."""
    waited = 0
    while True:
        moved = set()
        funding = read((low, high), moved)
        if funding[2] >= head or waited >= wait_s:
            return funding, moved
        sleep(HISTORY_POLL_S)
        waited += HISTORY_POLL_S


def funding_from_history(dsn, psql="psql", run=subprocess.run, timeout=30, pruned_totals=True, window=None, moved=None):
    """(deposits, withdrawals, head, pruned) per asset from the money projector's money_journal (movement 2 deposit, 3
    withdraw) plus, where age retention deleted old movements, the sums it kept of them. ``pruned`` is None on a history
    nothing was deleted from, else {"through_seq", "movements", "totals_unknown_through"}: ``movements`` deposits and
    withdrawals at or below journal seq ``through_seq`` are in the result from the totals, not from stored rows. A mark
    and totals that do not fit the stored rows (the first stored journal seq is not the mark plus one, or totals with
    the mark at 0) add ``"inconsistent"``, the reason: the sums cannot be trusted either way and are not judged.
    A history that an operator began above the first movement adds ``"start"``: {"first_seq", "first_time_us",
    "totals_seq", "totals_time_us", "amounts"}, the last three 0, 0 and {} until the core's totals were accepted.
    ``pruned_totals=False`` is a control only: the totals are not added (the check as it was before it knew them).
    ``window`` (low, high) sums the movements up to journal seq high only, and adds to the set ``moved`` every asset with
    a deposit or withdrawal above low and not above high."""
    schema = _history_psql(dsn, psql, run, timeout, HISTORY_PROBE_SQL).strip()
    if schema not in ("0", "1", "3", "7"):
        raise OperationalError("incomplete money history schema")
    sql = (_history_sql_through(*window) if window else HISTORY_SQL) + (HISTORY_PRUNED_SQL if schema != "0" else "")
    sql += (HISTORY_CATALOG_SQL if schema in ("3", "7") else "") + (HISTORY_START_SQL if schema == "7" else "")
    out = _history_psql(dsn, psql, run, timeout, sql)
    begins, begun, amounts = None, None, {}
    catalog, retained, seen = None, None, set()
    dep, wd, head, first, mark, from_totals, total_rows = {}, {}, None, None, None, 0, 0
    for line in out.split():
        f = line.split(",")
        try:
            if len(f) != 5:
                raise ValueError("not five fields")
            kind, a, b, c, d = f[0], int(f[1]), int(f[2]), int(f[3]), int(f[4])
        except ValueError as e:
            raise OperationalError(f"money history answer not understood: {line!r}: {e}")
        if kind in ("C", "H", "N", "M", "S", "B"):
            if kind in seen:
                raise OperationalError("duplicate history metadata")
            seen.add(kind)
        if kind == "C":
            if schema not in ("3", "7") or not 0 < a < 2**63 or not 2 <= b <= 64:
                raise OperationalError("invalid history catalog")
            catalog, retained = (a, b), c
        elif kind == "H":
            head = a
        elif kind == "N":
            first = a
        elif kind == "M":
            mark = (a, b)
        elif kind == "W" and window:
            moved.add(a)
        elif kind == "S" and schema == "7":
            begins = (a, b, c)
        elif kind == "B" and schema == "7":
            begun = (a, c)
        elif kind == "O" and schema == "7" and a not in amounts:
            amounts[a] = c
        elif kind in ("J", "T") and b in (2, 3):
            if kind == "T":
                from_totals += d
                total_rows += 1
                if not pruned_totals:
                    continue
            side = dep if b == 2 else wd
            side[a] = side.get(a, 0) + c
        else:
            raise OperationalError(f"money history answer not understood: {line!r}")
    if head is None:
        raise OperationalError("money history answer carries no head")
    pruned = None
    if mark is not None and (mark[0] > 0 or total_rows):
        pruned = {"through_seq": mark[0], "movements": from_totals, "totals_unknown_through": mark[1]}
        if mark[0] == 0:
            pruned["inconsistent"] = (f"money_journal_pruned_totals holds {from_totals} movements while the retention mark "
                                      f"is 0 (nothing deleted): the totals and the stored rows may count a movement twice")
        elif first != mark[0] + 1:
            pruned["inconsistent"] = (f"the retention mark is at journal seq {mark[0]} and the first stored journal seq is "
                                      f"{first or 'none'}, not {mark[0] + 1}: rows are missing above the mark, or the history "
                                      f"was rebuilt under the mark and totals of an earlier one")
    if window and pruned and pruned["through_seq"] > window[1]:
        pruned["inconsistent"] = (f"the retention mark is at journal seq {pruned['through_seq']}, above the position "
                                  f"{window[1]} the balances were read at")
    if begins or begun or amounts:
        if not begins or not begun or not catalog or mark is None:
            raise OperationalError("the start of the money history is incomplete")
        start = {"first_seq": begins[0], "first_time_us": begun[1], "totals_seq": begins[1], "totals_time_us": begins[2],
                 "amounts": amounts}
        pruned = pruned or {"through_seq": mark[0], "movements": from_totals, "totals_unknown_through": mark[1]}
        pruned["start"] = start
        misfit = _start_misfit(start, begun[0], mark, head, catalog)
        if misfit:
            pruned["inconsistent"] = misfit
    if catalog:
        if first is None or mark is None or min(first, head, *mark) < 0 or (head == 0) != (first == 0):
            raise OperationalError("missing or inconsistent catalog history bounds")
        if head == 0 and begins and not total_rows and not dep and not wd and retained == 0:
            return dep, wd, head, pruned, catalog       # begun, and the projector stored nothing yet: never judged
        if retained != head - mark[0] or (head > 0 and first != mark[0] + 1) or mark[1] > mark[0]:
            raise OperationalError("catalog history is not contiguous above the retention mark")
        if head == 0 and (mark != (0, 0) or total_rows or dep or wd):
            raise OperationalError("unexpected movement in empty catalog history")
        return dep, wd, head, pruned, catalog
    return dep, wd, head, pruned


def _start_misfit(start, genesis, mark, head, catalog):
    """Why the recorded start does not belong to this history, or None."""
    first, accepted = start["first_seq"], start["totals_seq"]
    if genesis != catalog[0]:
        return f"the start of the money history was set for genesis {genesis}, the history is of genesis {catalog[0]}"
    if first < 2 or start["first_time_us"] < 1 or mark[1] != first - 1 or mark[0] < first - 1:
        return (f"the money history is recorded to begin at journal seq {first}, and its retention mark names "
                f"{mark[1]} as the last movement without totals, not {first - 1}")
    if accepted == 0:
        return "amounts at the start of the money history without accepted totals" if start["amounts"] else None
    if accepted < first or start["totals_time_us"] < start["first_time_us"] or (head and accepted > head):
        return f"totals accepted as of journal seq {accepted} do not fit a history from {first} to {head}"
    # The totals name every asset there was when they were accepted. An asset listed later has none: it began at zero.
    named = len(start["amounts"])
    if not 2 <= named <= catalog[1] or set(start["amounts"]) != set(range(named)) or min(start["amounts"].values()) < 0:
        return f"the accepted totals do not name each of the {catalog[1]} assets once"
    return None


def utc_text(us):
    """A cluster time in microseconds as UTC, to the second above: nothing before that second is called proven."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(-(-us // 1_000_000)))


def _not_accepted_text(start):
    return (f"the money history begins at journal seq {start['first_seq']} ({utc_text(start['first_time_us'])}): the "
            f"movements before it are lost, and the core's totals were not accepted, so deposits and withdrawals before "
            f"it are unknown")


def history_start(funding):
    """The start of a history that does not begin at the first movement, or None."""
    return (funding[3] or {}).get("start") if funding is not None and len(funding) > 3 else None


FUNDING_ASSET_KEYS = {"deposits", "withdrawals"}
PRUNED_KEYS = {"through_seq", "movements", "totals_unknown_through"}


def funding_from_file(path):
    """{"head": n, "<asset>": {"deposits": n, "withdrawals": n}, ...} written from the money history (the stored rows
    plus the totals of what age retention deleted). "head" is required: the money history's journal head the file was
    read at (an integer), which the conservation is placed against the core's. An optional key "pruned" carries the
    retention mark of the history the file was written from ({"through_seq", "movements", "totals_unknown_through"}
    and an optional "inconsistent" reason), judged as for a history read directly. Anything else refuses (exit 1)."""
    try:
        with open(path) as fh:
            doc = strict_json(fh.read())
        if not isinstance(doc, dict):
            raise ValueError("not an object")
        if "head" not in doc:
            raise ValueError('no "head": the money history journal position the file was read at is required')
        head = _int(doc.pop("head"), "its head")
        pruned = doc.pop("pruned", None)
        if pruned is not None:
            extra = set(pruned) - PRUNED_KEYS - {"inconsistent"}
            if extra or not PRUNED_KEYS <= set(pruned):
                raise ValueError(f"pruned has keys {sorted(pruned)}, want {sorted(PRUNED_KEYS)} (and inconsistent)")
            pruned = dict({k: _int(pruned[k], f"pruned {k}") for k in PRUNED_KEYS},
                          **({"inconsistent": str(pruned["inconsistent"])} if pruned.get("inconsistent") else {}))
        dep, wd = {}, {}
        for a, v in doc.items():
            if not re.fullmatch(r"0|[1-9][0-9]*", a):
                raise ValueError(f"key {a!r} is not an asset id")
            _keys(v, FUNDING_ASSET_KEYS, f"asset {a}")
            dep[int(a)], wd[int(a)] = _int(v["deposits"], f"asset {a} deposits"), _int(v["withdrawals"], f"asset {a} withdrawals")
        return dep, wd, head, pruned
    except OperationalError as e:
        raise OperationalError(f"--funding-file {path}: {e}")
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        raise OperationalError(f"--funding-file {path}: {e}")


def core_counters(urls, timeout=5):
    """{member url: {core_pending_commands, core_release_backlog}} from each member's /metrics."""
    out = {}
    for url in urls:
        try:
            with urllib.request.urlopen(url, timeout=timeout) as r:
                text = r.read().decode()
        except OSError as e:
            raise OperationalError(f"core metrics unreadable: {url}: {e}")
        out[url] = counters_of(text)
    return out


CATALOG_COUNTERS = ("core_member_id", "core_catalog_genesis_id", "core_catalog_assets", "core_money_journal_enabled")
COUNTER_SERIES = ("core_pending_commands", "core_release_backlog", "core_journal_seq") + CATALOG_COUNTERS


def counters_of(text):
    """The included series of one member's /metrics as integers (the core prints its gauges as longs). A series that is
    not an integer (a float, NaN) or that appears twice is left out: the checks read it as missing, never as a number."""
    vals, bad = {}, set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] in COUNTER_SERIES:
            if parts[0] in vals or not re.fullmatch(r"-?[0-9]+", parts[1]):
                bad.add(parts[0])
            else:
                vals[parts[0]] = int(parts[1])
    return {k: v for k, v in vals.items() if k not in bad}


# --------------------------------------------------------------------------- the invariants

def floor_quote(price, qty):
    return price * qty // SCALE


def recompute(order):
    """(kind, low, high) of a live order's expected hold: exact when low == high."""
    side, typ = order["side"], order["type"]
    remaining, filled = int(order["remaining"]), int(order["filled"])
    if side == "SELL":
        return "exact", remaining, remaining
    if typ in PRICED:
        floor = floor_quote(int(order["price"]), remaining)
        if filled == 0:
            return "exact", floor, floor
        return "bounded", floor, int(order["hold_amount"])
    return "bounded", 0, int(order["hold_amount"])


def _drift(name, **kw):
    return dict({"check": name}, **kw)


def in_ranges(user, ranges):
    return any(lo <= user <= hi for lo, hi in ranges)


def core_journal_head(counters):
    """(head, members without one): the core's money journal head, the max of every member's integer
    core_journal_seq, or None when there is no member or any member reports none (a head read from some members only
    may be behind the leader's)."""
    if not counters:
        return None, []
    unheaded = sorted(url for url, v in counters.items() if type(v.get("core_journal_seq")) is not int)
    if unheaded:
        return None, unheaded
    return max(v["core_journal_seq"] for v in counters.values()), []


def catalog_identity(funding):
    return funding[4] if funding and len(funding) == 5 else None


def conservation_rows(bal, funding):
    """(per_asset, drifts): per asset that appears in the balances or the funding, the core's total (available +
    locked over every user) and the funding's deposits and withdrawals, and the assets where the total is not deposits
    minus withdrawals. A history that begins later, once the core's totals were accepted, adds what the core held at its
    start ("at_start"). Both empty with no funding."""
    if funding is None:
        return [], []
    dep, wd = funding[0], funding[1]
    per = {}
    for (u, a), (av, lk) in bal.items():
        per[a] = per.get(a, 0) + av + lk
    drifts, per_asset = [], []
    catalog = catalog_identity(funding)
    declared = set(range(catalog[1])) if catalog else set()
    start = history_start(funding)
    amounts = start["amounts"] if start and start["totals_seq"] else None
    for a in sorted(set(per) | set(dep) | set(wd) | declared):
        exp = dep.get(a, 0) - wd.get(a, 0)
        per_asset.append({"assetId": a, "total": per.get(a, 0), "deposits": dep.get(a, 0), "withdrawals": wd.get(a, 0)})
        if amounts is not None:
            exp += amounts.get(a, 0)
            per_asset[-1]["at_start"] = amounts.get(a, 0)
        if per.get(a, 0) != exp:
            drifts.append(_drift("conservation", userId=None, assetId=a, expected=exp, actual=per.get(a, 0),
                                 gap=per.get(a, 0) - exp))
    return per_asset, drifts


def judge(dump, orders, funding, zero_users=(), counters=None):
    """The checks over one stable pair; each check is {name, status, drifts}."""
    checks = []
    bal = {(u, a): (av, lk) for u, a, av, lk in dump["balances"]}
    holds = {}
    for oid, u, a, rem in dump["holds"]:
        holds.setdefault(oid, []).append((u, a, rem))
    live = {}
    for raw in orders:
        o = json.loads(raw)
        if o["status"] not in TERMINAL:
            live[int(o["order"])] = o

    # conservation
    core_head, unheaded = core_journal_head(counters)
    history_head = funding[2] if funding is not None else None
    pruned = funding[3] if funding is not None and len(funding) > 3 else None
    pruned = pruned and {k: v for k, v in pruned.items() if k != "start"}
    per_asset, drifts = conservation_rows(bal, funding)
    catalog = catalog_identity(funding)
    start = history_start(funding)
    # Empty balances require an independent identity from every core member and the history.
    catalog_expected = any(v.get("core_catalog_genesis_id") or v.get("core_catalog_assets")
                           for v in (counters or {}).values())
    if (catalog or catalog_expected) and (
            not catalog or not counters or len(per_asset) != catalog[1]
            or {v.get("core_member_id") for v in counters.values()} != set(range(len(counters)))
            or any((v.get("core_catalog_genesis_id"), v.get("core_catalog_assets")) != catalog
                   or v.get("core_money_journal_enabled") != 1 for v in counters.values())
            or (history_head == 0 and not start and (core_head != 0 or bal or holds or live
                                       or any(v.get("core_journal_seq") != 0 for v in counters.values())))):
        checks.append({"name": "conservation", "status": "INDETERMINATE", "drifts": [],
                       "reason": "catalog identity, journal or initial balances not proven"})
    elif funding is None:
        checks.append({"name": "conservation", "status": "INDETERMINATE", "reason": "no funding source", "drifts": []})
    elif type(history_head) is not int:
        # OK is placed at a journal position on both sides: a funding without its history head is never judged
        checks.append({"name": "conservation", "status": "INDETERMINATE", "drifts": [], "per_asset": per_asset,
                       "reason": "the funding carries no money history head: it cannot be placed against the core"})
    elif core_head is None:
        # the lag guard never depends on an optional read: a history that cannot be placed against the core is not judged
        checks.append({"name": "conservation", "status": "INDETERMINATE", "drifts": [], "per_asset": per_asset,
                       "reason": f"the core's money journal head (core_journal_seq, an integer on every member) was not "
                                 f"read{' on ' + ', '.join(unheaded) if unheaded else ''}: the money history at journal "
                                 f"{history_head} cannot be placed against the core"})
    elif start and history_head == 0:
        checks.append({"name": "conservation", "status": "INDETERMINATE", "drifts": [], "per_asset": per_asset,
                       "reason": f"the money history begins at journal seq {start['first_seq']} and holds no movement yet"})
    elif history_head < core_head:
        checks.append({"name": "conservation", "status": "INDETERMINATE", "drifts": [], "per_asset": per_asset,
                       "reason": f"the money history is behind the core: journal {history_head} of {core_head}"})
    elif pruned and pruned.get("inconsistent"):
        # neither a breach nor a pass: the pieces the sum is made of do not belong together
        checks.append({"name": "conservation", "status": "INDETERMINATE", "drifts": [], "pruned": pruned,
                       "per_asset": per_asset, "reason": pruned["inconsistent"]})
    elif start and not start["totals_seq"]:
        checks.append({"name": "conservation", "status": "INDETERMINATE", "drifts": [], "pruned": pruned,
                       "per_asset": per_asset, "reason": _not_accepted_text(start)})
    elif pruned and pruned["totals_unknown_through"] > 0 and not start:
        # a history cut by a delete that kept no sums: any number computed from what is left would be a guess
        checks.append({"name": "conservation", "status": "INDETERMINATE", "drifts": [], "pruned": pruned,
                       "per_asset": per_asset, "reason": f"the money history holds no movement at or below journal seq "
                                 f"{pruned['totals_unknown_through']} and no totals of them (deleted before the retention "
                                 f"totals existed): deposits and withdrawals below it are unknown"})
    else:
        if per_asset:
            check = {"name": "conservation", "status": "FAIL" if drifts else "PASS", "drifts": drifts,
                     "per_asset": per_asset}
        else:
            # no asset in the core and none in the funding: there is nothing to conserve, and nothing proven
            check = {"name": "conservation", "status": "INDETERMINATE", "drifts": [],
                     "reason": "no asset in the core's balances or the money history: nothing to judge"}
        notes = []
        if start:
            notes.append(f"cannot be proven before {utc_text(start['totals_time_us'])}: the money history begins at journal "
                         f"seq {start['first_seq']}, with the core's totals accepted as of journal seq {start['totals_seq']}")
        if pruned:
            check["pruned"] = pruned
        if pruned and (pruned["movements"] or not start):
            notes.append(f"{pruned['movements']} deposits and withdrawals at or below journal seq "
                         f"{pruned['through_seq']} come from the pruned totals (age retention deleted their rows)")
        if notes:
            check["note"] = "; ".join(notes)
        checks.append(check)

    # locked equals the sum of holds
    sums = {}
    for oid, rows in holds.items():
        for u, a, rem in rows:
            sums[(u, a)] = sums.get((u, a), 0) + rem
    drifts = []
    for key in sorted(set(sums) | {k for k, v in bal.items() if v[1] != 0}):
        locked = bal.get(key, (0, 0))[1]
        if locked != sums.get(key, 0):
            drifts.append(_drift("locked_vs_holds", userId=key[0], assetId=key[1], expected=sums.get(key, 0), actual=locked,
                                 gap=locked - sums.get(key, 0)))
    checks.append({"name": "locked_vs_holds", "status": "FAIL" if drifts else "PASS", "drifts": drifts})

    # every hold belongs to a live order
    drifts = []
    for oid in sorted(holds):
        for u, a, rem in holds[oid]:
            o = live.get(oid)
            if o is None or int(o["user"]) != u or int(o["hold_asset"]) != a:
                drifts.append(_drift("holds_live", orderId=oid, userId=u, assetId=a, actual=rem, expected=0, gap=rem,
                                     reason="no live order" if o is None else "order of another user or hold asset"))
    checks.append({"name": "holds_live", "status": "FAIL" if drifts else "PASS", "drifts": drifts})

    # every live order's hold equals the recomputed value
    drifts, bounded = [], 0
    for oid in sorted(live):
        o = live[oid]
        have = sum(rem for u, a, rem in holds.get(oid, []))
        if oid not in holds:
            drifts.append(_drift("order_holds", orderId=oid, userId=int(o["user"]), assetId=int(o["hold_asset"]),
                                 expected="a hold", actual=0, gap=0, reason="live order without a hold"))
            continue
        kind, low, high = recompute(o)
        bounded += kind == "bounded"
        if not low <= have <= high:
            drifts.append(_drift("order_holds", orderId=oid, userId=int(o["user"]), assetId=int(o["hold_asset"]),
                                 expected=low if kind == "exact" else [low, high], actual=have,
                                 gap=have - low if have < low else have - high, reason=kind))
    checks.append({"name": "order_holds", "status": "FAIL" if drifts else "PASS", "drifts": drifts,
                   "bounded_orders": bounded})

    # the simulator's own users hold nothing
    if zero_users:
        drifts = [_drift("zero_holds", orderId=oid, userId=u, assetId=a, actual=rem, expected=0, gap=rem)
                  for oid in sorted(holds) for u, a, rem in holds[oid] if in_ranges(u, zero_users) and rem]
        checks.append({"name": "zero_holds", "status": "FAIL" if drifts else "PASS", "drifts": drifts,
                       "users": [list(r) for r in zero_users]})

    drifts = [_drift("non_negativity", userId=u, assetId=a, field=f, expected=0, actual=v, gap=v)
              for (u, a), (av, lk) in sorted(bal.items()) for f, v in (("available", av), ("locked", lk)) if v < 0]
    checks.append({"name": "non_negativity", "status": "FAIL" if drifts else "PASS", "drifts": drifts})

    if counters is None:
        checks.append({"name": "core_counters", "status": "INDETERMINATE",
                       "reason": "no --core-metrics: core_pending_commands and core_release_backlog not read", "drifts": []})
    else:
        drifts = [_drift("core_counters", member=url, field=k, expected=0, actual=v, gap=v)
                  for url, vals in sorted(counters.items()) for k, v in sorted(vals.items())
                  if k not in CATALOG_COUNTERS and k != "core_journal_seq" and v != 0]
        missing = [url for url, vals in counters.items()
                   if not {"core_pending_commands", "core_release_backlog"} <= set(vals)]
        status = "FAIL" if drifts else "INDETERMINATE" if missing else "PASS"
        checks.append({"name": "core_counters", "status": status, "drifts": drifts,
                       **({"reason": "counter missing on " + ", ".join(missing)} if missing else {})})
    residual = [d for c in checks if c["name"] in ("holds_live", "zero_holds") for d in c["drifts"]]
    return checks, residual, len(live)


def _awaits_totals(check, funding):
    """Conservation is left unjudged for the one reason that the core's totals at the start of the history were not
    accepted. More attempts cannot change that."""
    start = history_start(funding)
    return bool(start and not start["totals_seq"] and check["status"] == "INDETERMINATE"
                and check.get("reason") == _not_accepted_text(start))


def judge_moving(d1, o1, d2, o2, funding, moved, zero_users=(), counters=None):
    """The checks of one attempt while trading runs, on the reads d1, o1, d2, o2 in that order. conservation and
    non_negativity are d2's own, exact at its position. The others compare reads of different positions, so they judge
    only what is the same on both sides of the read it is compared with, and are PARTIAL when something else moved."""
    checks, _, live = judge(d2, o2, funding, zero_users, counters)
    by_name = {c["name"]: c for c in checks}
    if moved and by_name["conservation"]["status"] in ("PASS", "FAIL"):
        c = by_name["conservation"]
        c.update(status="INDETERMINATE", drifts=[d for d in c["drifts"] if d["assetId"] not in moved],
                 reason="a deposit or withdrawal was booked while the balances were read: asset "
                        + ", ".join(str(a) for a in sorted(moved)))

    def holds_of(dump):
        out = {}
        for oid, u, a, rem in dump["holds"]:
            out.setdefault(oid, []).append((u, a, rem))
        return out

    def locked_of(dump):
        locked, sums = {}, {}
        for u, a, _, lk in dump["balances"]:
            if lk:
                locked[(u, a)] = lk
        for _, u, a, rem in dump["holds"]:
            sums[(u, a)] = sums.get((u, a), 0) + rem
        return locked, sums

    def set_check(name, drifts, judged, moving):
        by_name[name].update(status="FAIL" if drifts else "PARTIAL" if moving else "PASS", drifts=drifts,
                             judged=judged, moving=moving)

    h1, h2 = holds_of(d1), holds_of(d2)
    before = {int(o["order"]): o for o in map(json.loads, o1) if o["status"] not in TERMINAL}
    after = {int(o["order"]): o for o in map(json.loads, o2) if o["status"] not in TERMINAL}

    # A dump that names its log position is one position; older ones read balances and holds one after the other
    if "asOfLogPosition" not in d2["markers"]:
        (l1, s1), (l2, s2) = locked_of(d1), locked_of(d2)
        keys = set(l1) | set(s1) | set(l2) | set(s2)
        still = {k for k in keys if l1.get(k, 0) == l2.get(k, 0) and s1.get(k, 0) == s2.get(k, 0)}
        drifts = [_drift("locked_vs_holds", userId=k[0], assetId=k[1], expected=s2.get(k, 0), actual=l2.get(k, 0),
                         gap=l2.get(k, 0) - s2.get(k, 0)) for k in sorted(still) if l2.get(k, 0) != s2.get(k, 0)]
        set_check("locked_vs_holds", drifts, len(still), len(keys) - len(still))

    # o1 lies between d1 and d2: a hold equal in both has its order in o1
    still, drifts = [oid for oid in sorted(h2) if h1.get(oid) == h2[oid]], []
    for oid in still:
        for u, a, rem in h2[oid]:
            o = before.get(oid)
            if o is None or int(o["user"]) != u or int(o["hold_asset"]) != a:
                drifts.append(_drift("holds_live", orderId=oid, userId=u, assetId=a, actual=rem, expected=0, gap=rem,
                                     reason="no live order" if o is None else "order of another user or hold asset"))
    set_check("holds_live", drifts, len(still), len(h2) - len(still))

    # d2 lies between o1 and o2: an order equal in both has its hold in d2
    still, drifts, bounded = [oid for oid in sorted(after) if before.get(oid) == after[oid]], [], 0
    for oid in still:
        o, have = after[oid], sum(rem for _, _, rem in h2.get(oid, []))
        if oid not in h2:
            drifts.append(_drift("order_holds", orderId=oid, userId=int(o["user"]), assetId=int(o["hold_asset"]),
                                 expected="a hold", actual=0, gap=0, reason="live order without a hold"))
            continue
        kind, low, high = recompute(o)
        bounded += kind == "bounded"
        if not low <= have <= high:
            drifts.append(_drift("order_holds", orderId=oid, userId=int(o["user"]), assetId=int(o["hold_asset"]),
                                 expected=low if kind == "exact" else [low, high], actual=have,
                                 gap=have - low if have < low else have - high, reason=kind))
    set_check("order_holds", drifts, len(still), len(after) - len(still))
    by_name["order_holds"]["bounded_orders"] = bounded

    # Commands in flight are what trading is: only a counter that is not there leaves the check unjudged
    c = by_name["core_counters"]
    if c["status"] == "FAIL":
        c.update(status="PARTIAL", drifts=[], note="commands were in flight: "
                 + ", ".join(f"{d['field']} {d['actual']} on {d['member']}" for d in c["drifts"]))
    return checks, [d for c in checks if c["name"] in ("holds_live", "zero_holds") for d in c["drifts"]], live


class MovingSweep:
    """The attempts of one sweep judged while trading runs. ``attempt`` answers True when the sweep has its answer: a
    confirmed difference, or a second attempt whose conservation passed with no difference anywhere. A difference counts
    once CONFIRM_ATTEMPTS attempts in a row show it: an asset's total that is off by any amount, a hold off by the same
    amount. A negative balance needs no second look."""

    def __init__(self, funding_read, zero_users, retries, sleep):
        self.funding_read, self.zero_users, self.retries, self.sleep = funding_read, zero_users, retries, sleep
        self.n, self.streak, self.last, self.status = 0, {}, None, None

    @staticmethod
    def _key(d):
        whole = d["check"] == "conservation"
        return (d["check"], d.get("orderId"), d.get("userId"), d.get("assetId"), None if whole else d["gap"])

    def attempt(self, n, d1, o1, before, d2, after, o2):
        self.n += 1
        final = n >= self.retries
        low, high = core_journal_head(before)[0], core_journal_head(after)[0]
        head = high
        if type(d2["markers"].get("journalSeq")) is int:
            low = high = d2["markers"]["journalSeq"]
        if low is None or high is None or head is None:
            self.streak, self.last, self.status = {}, None, None
            return False
        if high < low:
            raise OperationalError(f"the core's money journal head went back from {low} to {high}")
        funding, moved = funding_at(self.funding_read, low, high, head, self.sleep)
        checks, residual, live = judge_moving(d1, o1, d2, o2, funding, moved, self.zero_users, after)
        drifts = [d for c in checks for d in c["drifts"]]
        self.streak = {k: self.streak.get(k, 0) + 1 for k in {self._key(d) for d in drifts}}
        confirmed = any(d["check"] == "non_negativity" for d in drifts) or CONFIRM_ATTEMPTS <= max(
            self.streak.values(), default=0)
        if final and not confirmed:
            # A real hold difference stands still and is confirmed by now: one only the last attempt shows is the core
            # moving between two of its reads
            passing = {self._key(d) for d in drifts if d["check"] != "conservation" and self.streak[self._key(d)] == 1}
            for c in checks:
                if any(self._key(d) in passing for d in c["drifts"]):
                    c["drifts"] = [d for d in c["drifts"] if self._key(d) not in passing]
                    c["status"] = "FAIL" if c["drifts"] else "PARTIAL"
            drifts = [d for d in drifts if self._key(d) not in passing]
            residual = [d for d in residual if self._key(d) not in passing]
        self.last = {"dump": d2, "funding": funding, "checks": checks, "residual": residual, "live": live, "at": high}
        judged = all(c["status"] in ("PASS", "PARTIAL") for c in checks)
        unjudged = [c for c in checks if c["status"] == "INDETERMINATE"]
        self.status = ("VIOLATED" if confirmed else "OK" if judged else
                       "INDETERMINATE" if unjudged and not drifts else None)
        if confirmed:
            # Only what was confirmed is reported
            for c in checks:
                c["drifts"] = [d for d in c["drifts"] if d["check"] == "non_negativity"
                               or self.streak[self._key(d)] >= CONFIRM_ATTEMPTS]
                if c["status"] == "FAIL" and not c["drifts"]:
                    c["status"] = "PARTIAL"
                elif c["drifts"]:
                    c["status"] = "FAIL"
            self.last["residual"] = [d for d in residual if self.streak[self._key(d)] >= CONFIRM_ATTEMPTS]
            return True
        settled = self.status == "OK" or (self.status == "INDETERMINATE" and not moved and all(
            c["status"] != "INDETERMINATE" or _awaits_totals(c, funding) for c in checks))
        return settled and self.n >= min(2, self.retries)


def residual_text(d):
    return f"residual hold: user {d['userId']} asset {d['assetId']} {d['actual']}"


def _name_history_start(result, funding):
    """A key of its own: whoever reads an answer without knowing it must not take the verdict for one since genesis."""
    start = history_start(funding)
    if start:
        result["history_start"] = {"first_seq": start["first_seq"], "first_time_us": start["first_time_us"],
                                   "totals_seq": start["totals_seq"] or None,
                                   "proven_from_us": start["totals_time_us"] or None}


def _moving_result(result, moving, t0):
    last, status = moving.last, moving.status
    dump, funding = last["dump"], last["funding"]
    conservation = next(c for c in last["checks"] if c["name"] == "conservation")
    if "per_asset" in conservation:
        result["per_asset"] = conservation["per_asset"]
    if catalog_identity(funding):
        result["catalog_genesis_id"] = catalog_identity(funding)[0]
    _name_history_start(result, funding)
    result.update(statement=STATEMENT_MOVING, judged_by="position", status=status, checks=last["checks"],
                  judged_at={"core_journal_seq": last["at"], "history_head": funding[2]},
                  residual_holds=last["residual"], position=dump["markers"], live_orders=last["live"],
                  hold_entries=len(dump["holds"]), balance_rows=len(dump["balances"]),
                  accounts=len({b[0] for b in dump["balances"]}), violated=status == "VIOLATED",
                  indeterminate=status == "INDETERMINATE", duration_ms=int((time.time() - t0) * 1000))
    return result, {"OK": EXIT_OK, "VIOLATED": EXIT_VIOLATED, "INDETERMINATE": EXIT_INDETERMINATE}[status]


def sweep(reader, funding_source, zero_users=(), counters_source=None, retries=5, wait_ms=1000, sleep=time.sleep,
          stable=content_stable, log=None, funding_through=None):
    """One core-mode sweep: the result document and its exit code (0 green: every check judged and passed, 2 violated,
    3 unstable to the end, 4 indeterminate: nothing violated and at least one check not judged). ``funding_through`` (the money history read up to a journal position) lets the sweep be
    judged by position while trading runs."""
    t0 = time.time()
    moving = MovingSweep(funding_through, zero_users, retries, sleep) if funding_through and counters_source else None
    dump, orders, funding, attempts = stable_read(reader, retries, wait_ms, sleep, stable, log, funding_source,
                                                  counters_source, moving.attempt if moving else None)
    result = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "mode": "core", "statement": STATEMENT, "attempts": attempts}
    if dump is None and moving and moving.status:
        return _moving_result(result, moving, t0)
    if dump is None:
        result.update(status="UNSTABLE", checks=[], violated=False, indeterminate=True,
                      duration_ms=int((time.time() - t0) * 1000))
        return result, EXIT_UNSTABLE
    counters = counters_source() if counters_source else None
    checks, residual, n_live = judge(dump, orders, funding, zero_users, counters)
    violated = any(c["status"] == "FAIL" for c in checks)
    # Anything that is not PASS or FAIL was not judged: it never reads as OK
    indeterminate = any(c["status"] not in ("PASS", "FAIL") for c in checks)
    conservation = next(c for c in checks if c["name"] == "conservation")
    if "per_asset" in conservation:
        # per asset: the core's total (available + locked over every user) and the money history's deposits and
        # withdrawals it was judged against; always present when the sweep is OK
        result["per_asset"] = conservation["per_asset"]
    history_head = funding[2] if funding is not None else None
    # the journal position the sweep was judged at: the core's money journal head (max over the members, every member
    # an integer) and the money history's head read inside the stable window
    result["judged_at"] = {"core_journal_seq": core_journal_head(counters)[0],
                           "history_head": history_head if type(history_head) is int else None}
    if catalog_identity(funding):
        result["catalog_genesis_id"] = catalog_identity(funding)[0]
    _name_history_start(result, funding)
    result.update(status="VIOLATED" if violated else "INDETERMINATE" if indeterminate else "OK", checks=checks, residual_holds=residual, position=dump["markers"],
                  live_orders=n_live, hold_entries=len(dump["holds"]), balance_rows=len(dump["balances"]),
                  accounts=len({b[0] for b in dump["balances"]}), violated=violated,
                  indeterminate=indeterminate, duration_ms=int((time.time() - t0) * 1000))
    return result, EXIT_VIOLATED if violated else EXIT_INDETERMINATE if indeterminate else EXIT_OK
