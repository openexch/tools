#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tests for the money invariant checker.

money_check.py is the thing that decides whether the ledger is sound. These tests run the
core expected side against fakes of CoreDump, the order snapshot and psql (a real
PostgreSQL only where one is given), so they run anywhere with the stdlib, matching
money_check's own zero-dependency rule.

    python3 -m unittest discover -s money-check
"""
import json
import os
import shutil
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import core_expected  # noqa: E402
from money_check import (  # noqa: E402
    build_arg_parser,
    core_env,
    main,
)

HERE = os.path.dirname(os.path.abspath(__file__))


class PackageStatement(unittest.TestCase):
    """--describe is what the package manifest is written from: the build's own constants, and every environment key
    the program reads."""

    def describe(self):
        import contextlib
        import io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(["--describe"])
        self.assertEqual(code, 0)
        return json.loads(out.getvalue())

    def test_describe_states_the_constants(self):
        self.assertEqual(self.describe(), {
            "provides": {"market-catalog": 1},
            "requires": {"money-wire": [15, 15], "bridge-cli": [2, 3], "engine-http": [1, 1], "money-read-db": [2, 2]},
            "moneySchemaSha256": core_expected.MONEY_SCHEMA["sha256"],
            "settings": ["MONEY_CHECK_STABLE_RETRIES", "MONEY_CHECK_STABLE_WAIT_MS"],
        })
        self.assertEqual(self.describe()["provides"], core_expected.PROVIDES)
        self.assertEqual(self.describe()["requires"], {k: list(v) for k, v in core_expected.REQUIRES.items()})

    def test_the_money_wire_range_is_the_pinned_schema(self):
        version = core_expected.MONEY_SCHEMA["version"]
        self.assertEqual(core_expected.REQUIRES["money-wire"], (version, version))

    def test_every_setting_is_read(self):
        with mock.patch.dict(os.environ, {k: str(v + 7) for k, v in core_expected.SETTINGS.items()}):
            args = build_arg_parser().parse_args([])
        self.assertEqual((args.stable_retries, args.stable_wait_ms),
                         (core_expected.SETTINGS["MONEY_CHECK_STABLE_RETRIES"] + 7,
                          core_expected.SETTINGS["MONEY_CHECK_STABLE_WAIT_MS"] + 7))
        with mock.patch.dict(os.environ, clear=True):
            args = build_arg_parser().parse_args([])
        self.assertEqual((args.stable_retries, args.stable_wait_ms), (5, 1000))

    def test_the_environment_is_read_only_through_setting(self):
        """setting() is the one reader of a key; core_expected only hands the whole environment on to the two reads."""
        reads = {}
        for name in ("money_check.py", "core_expected.py"):
            with open(os.path.join(HERE, name)) as f:
                reads[name] = [line.strip() for line in f if "os.environ" in line or "getenv" in line]
        self.assertEqual(reads, {
            "money_check.py": ["return int(os.environ.get(key, core_expected.SETTINGS[key]))"],
            "core_expected.py": ["env = dict(os.environ)"],
        })


class MoneySchemaPin(unittest.TestCase):
    """The names money-check refuses everything else by are the pinned money schema's: the file itself (fetched by CI
    from MONEY_SCHEMA's blob into MONEY_CHECK_SCHEMA_XML) has the pinned sha256, version and enum names."""

    def setUp(self):
        path = os.environ.get("MONEY_CHECK_SCHEMA_XML")
        if not path:
            if os.environ.get("GITHUB_ACTIONS"):
                self.fail("MONEY_CHECK_SCHEMA_XML is not set: CI fetches the pinned money schema for this test")
            self.skipTest("MONEY_CHECK_SCHEMA_XML not set")
        with open(path, "rb") as f:
            self.data = f.read()

    def test_the_file_is_the_pinned_one(self):
        import hashlib
        self.assertEqual(hashlib.sha256(self.data).hexdigest(), core_expected.MONEY_SCHEMA["sha256"])
        root = ET.fromstring(self.data)
        self.assertEqual((root.get("id"), root.get("version")), ("2", str(core_expected.MONEY_SCHEMA["version"])))

    def test_the_names_are_the_schema_enums(self):
        root = ET.fromstring(self.data)
        enums = {e.get("name"): {v.get("name") for v in e.iter("validValue")} for e in root.iter("enum")}
        self.assertEqual(enums["OrderStatus"], core_expected.ORDER_STATUSES)
        self.assertEqual(enums["Side"], core_expected.ORDER_SIDES)
        self.assertEqual(enums["OrderType"], core_expected.ORDER_TYPES)
        self.assertEqual(enums["TimeInForce"], core_expected.ORDER_TIFS)

class SourceSelection(unittest.TestCase):
    """The core is the only ledger source and no flag chooses one: --store and the flags of the retired Redis and OMS
    stack are usage errors (64), never 2 (an invariant violated)."""

    def run_main(self, argv):
        import contextlib
        import io
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = main(argv)
        return code, err.getvalue()

    def test_store_is_unknown(self):
        for argv in (["--store", "core"], ["--store=core"], ["--store", "redis"]):
            with self.subTest(argv=argv):
                code, err = self.run_main(argv)
                self.assertEqual(code, 64)
                self.assertIn("unrecognized arguments", err)

    def test_retired_stack_flags_are_unknown(self):
        for flag in ("--oms-url", "--redis-host", "--redis-port", "--redis-db", "--sim-log", "--extra-deposits",
                     "--users", "--asset-map", "--loop", "--max-sweeps", "--tolerance", "--http-timeout",
                     "--ae-dump-cmd", "--core-dump-cmd", "--ae-timeout", "--store"):
            with self.subTest(flag=flag):
                code, err = self.run_main([flag, "x"])
                self.assertEqual(code, 64)
                self.assertIn("unrecognized arguments", err)

    def test_an_abbreviated_flag_is_refused(self):
        code, _ = self.run_main(["--funding", "f.json"])
        self.assertEqual(code, 64)

    def test_negative_control_the_core_flags_parse(self):
        args = build_arg_parser().parse_args(["--core-bridge-jar", "b.jar", "--core-bridge-sha256", "a" * 64,
                                              "--core-timeout", "5"])
        self.assertEqual((args.core_bridge_jar, args.core_bridge_sha256, args.core_timeout), ("b.jar", "a" * 64, 5))

    def test_the_cut_flags_are_gone(self):
        for flag in ("--cut", "--artifact-root"):
            with self.subTest(flag=flag):
                code, err = self.run_main([flag, "x"])
                self.assertEqual(code, 64)
                self.assertIn("unrecognized arguments", err)


class CoreReadEnvironment(unittest.TestCase):
    """dump and order-dump (both core-bridge.jar, the same settings) address the same core. CoreDump builds its ingress endpoints with the cluster-kit port math, whose stride defaults to 0, so a
    dump without the stride sends all three members' requests to one port on a box that runs several members."""

    ARGV = ["--core-addresses", "10.0.0.1,10.0.0.2,10.0.0.3", "--core-port-base", "9300",
            "--local-host", "10.0.0.9", "--driver-mode", "embedded"]

    # core-bridge.jar's names (BridgeConfig.fromEnv, ClusterPorts.stride, CoreDumpDriver), read by both subcommands
    SAME_VALUE = (("BRIDGE_CORE_CLUSTER_ADDRESSES", "BRIDGE_CORE_CLUSTER_ADDRESSES"),
                  ("BRIDGE_CORE_PORT_BASE", "BRIDGE_CORE_PORT_BASE"), ("CLUSTER_PORT_STRIDE", "CLUSTER_PORT_STRIDE"),
                  ("BRIDGE_LOCAL_HOST", "BRIDGE_LOCAL_HOST"), ("COREDUMP_DRIVER_MODE", "COREDUMP_DRIVER_MODE"))

    def env(self, *extra):
        return core_env(build_arg_parser().parse_args(self.ARGV + list(extra)), "tool-key", "admin-key")

    def test_the_dump_carries_the_default_stride(self):
        self.assertEqual(self.env()["dump"].get("CLUSTER_PORT_STRIDE"), "100")

    def test_the_dump_carries_a_given_stride(self):
        for stride in ("0", "7", "100"):
            with self.subTest(stride=stride):
                env = self.env("--core-port-stride", stride)
                self.assertEqual(env["dump"].get("CLUSTER_PORT_STRIDE"), stride)
                self.assertEqual(env["probe"]["CLUSTER_PORT_STRIDE"], stride)

    def test_both_reads_address_the_same_core(self):
        env = self.env("--core-port-stride", "100")
        for dump_name, probe_name in self.SAME_VALUE:
            with self.subTest(dump=dump_name, probe=probe_name):
                self.assertIn(dump_name, env["dump"])
                self.assertEqual(env["dump"][dump_name], env["probe"][probe_name])

    def test_each_read_presents_its_own_key(self):
        env = self.env()
        self.assertEqual((env["dump"]["CORE_AUTH_CREDENTIAL"], env["probe"]["CORE_AUTH_CREDENTIAL"]),
                         ("tool-key", "admin-key"))


class CoreBridgeProgram(unittest.TestCase):
    """Both reads run from core-bridge.jar, re-hashed against the sha256 named: no jar, no digest, a malformed digest or
    other bytes refuse to run (exit 1)."""

    def setUp(self):
        import hashlib
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        self.private = tempfile.mkdtemp(dir=self.dir)   # mkdtemp: 0700
        self.jar = os.path.join(self.dir, "core-bridge.jar")
        with open(self.jar, "wb") as fh:
            fh.write(b"core-bridge")
        self.sha = hashlib.sha256(b"core-bridge").hexdigest()

    def tearDown(self):
        self.tmp.cleanup()

    def test_both_reads_are_the_jar_subcommands_of_a_private_copy(self):
        dump, orders = core_expected.bridge_programs(self.jar, self.sha, self.private, java=("java",))
        copy = os.path.join(self.private, "core-bridge.jar")
        self.assertEqual(dump, ["java", "-jar", copy, "dump"])
        self.assertEqual(orders, ["java", "-jar", copy, "order-dump"])
        self.assertEqual(os.stat(copy).st_mode & 0o777, 0o600)
        with open(copy, "rb") as fh:
            self.assertEqual(fh.read(), b"core-bridge")
        os.unlink(copy)
        dump, _ = core_expected.bridge_programs(self.jar, self.sha, self.private)
        self.assertEqual(dump[:2], ["java", "--add-opens"])

    def test_a_jar_swapped_after_the_hash_never_runs(self):
        # the reads run the copy that was hashed: other bytes at the named path afterwards change nothing
        dump, _ = core_expected.bridge_programs(self.jar, self.sha, self.private, java=("java",))
        with open(self.jar, "wb") as fh:
            fh.write(b"evil")
        self.assertNotEqual(dump[2], self.jar)
        with open(dump[2], "rb") as fh:
            self.assertEqual(fh.read(), b"core-bridge")

    def test_the_copy_goes_only_to_a_private_directory(self):
        os.chmod(self.private, 0o755)
        with self.assertRaisesRegex(core_expected.OperationalError, "not a 0700 directory"):
            core_expected.bridge_programs(self.jar, self.sha, self.private)

    def test_no_jar_no_digest_or_other_bytes_refuse(self):
        E = core_expected.OperationalError
        with self.assertRaisesRegex(E, "needs --core-bridge-jar"):
            core_expected.bridge_programs(None, self.sha, self.private)
        for bad in (None, "", self.sha.upper(), self.sha[:-1], self.sha + "0"):
            with self.subTest(sha=bad), self.assertRaisesRegex(E, "needs --core-bridge-sha256"):
                core_expected.bridge_programs(self.jar, bad, self.private)
        with self.assertRaisesRegex(E, "could not be copied"):
            core_expected.bridge_programs(os.path.join(self.dir, "missing.jar"), self.sha, self.private)
        with open(self.jar, "ab") as fh:
            fh.write(b"x")
        with self.assertRaisesRegex(E, "hashes to .* not the named"):
            core_expected.bridge_programs(self.jar, self.sha, self.private)

    def test_key_files_must_be_private(self):
        path = os.path.join(self.dir, "admin.key")
        with open(path, "w") as fh:
            fh.write("12:ADMIN:00ff\n")
        os.chmod(path, 0o644)
        with self.assertRaisesRegex(core_expected.OperationalError, "readable by others"):
            core_expected.read_key(path, "--admin-key-file")
        os.chmod(path, 0o600)
        self.assertEqual(core_expected.read_key(path, "--admin-key-file"), "12:ADMIN:00ff")


# --------------------------------------------------------------------------- core expected side over dump fixtures

M = 10 ** 8


def dump_doc(balances, holds, consume=10, trade=5):
    return {"balances": [{"userId": u, "assetId": a, "available": av, "locked": lk} for u, a, av, lk in balances],
            "holds": [{"orderId": o, "userId": u, "assetId": a, "remaining": r} for o, u, a, r in holds],
            "consumePosition": consume, "lastAppliedTradeId": trade, "journalSeq": 9, "asOfLogPosition": 8192,
            "ledgerChangedAt": 4096}


def order(oid, user, side, price, qty, filled=0, status="NEW", typ="LIMIT", hold_amount=None):
    hold_asset = 0 if side == "BUY" else 1
    if hold_amount is None:
        hold_amount = price * qty // M if side == "BUY" else qty
    return {"order": oid, "user": user, "market": 1, "status": status, "side": side, "type": typ, "tif": "GTC",
            "price": price, "quantity": qty, "filled": filled, "remaining": qty - filled, "stop_price": 0,
            "display_qty": 0, "expires_at_us": 0, "hold_asset": hold_asset, "hold_amount": hold_amount,
            "me_order_id": oid + 1000, "hidden_qty": 0, "slice_seq": 0, "budget": 0}


class Proc:
    def __init__(self, rc, out="", err=""):
        self.returncode, self.stdout, self.stderr = rc, out, err


class FakeCore:
    """A scripted core behind the two programs: ``states`` is a list of (dump doc, orders) the reads walk through (one
    state per read of each program); ``dump_rc`` overrides CoreDump's exit code."""

    def __init__(self, states, dump_rc=0, timeout=False, by_read=False):
        self.states, self.dump_rc, self.timeout, self.dumps, self.orders = states, dump_rc, timeout, 0, 0
        self.by_read = by_read   # True: the state is a function of the read count over both programs (a moving core)

    def state(self, own):
        i = self.dumps + self.orders if self.by_read else own
        return self.states[min(i, len(self.states) - 1)]

    def run(self, argv, **kw):
        if self.timeout:
            import subprocess
            raise subprocess.TimeoutExpired(argv, kw.get("timeout"))
        if argv[-1] == "order-dump":
            st = self.state(self.orders)
            self.orders += 1
            return Proc(0, json.dumps({"pages": 1, "count": len(st[1]), "asOfLogPosition": 4096, "orders": st[1]}) + "\n")
        st = self.state(self.dumps)
        self.dumps += 1
        if self.dump_rc:
            return Proc(self.dump_rc, "", "CoreDump: snapshot incomplete after 30000ms")
        return Proc(0, json.dumps(st[0]))


ENV = {"common": {}, "dump": {}, "probe": {}}
CLEAN = (dump_doc([(1, 0, 900 * M, 100 * M), (2, 1, 5 * M, 5 * M)], [(11, 1, 0, 100 * M), (12, 2, 1, 5 * M)]),
         [order(11, 1, "BUY", 10 * M, 10 * M), order(12, 2, "SELL", 20 * M, 5 * M)])
FUNDING = lambda: ({0: 1000 * M, 1: 10 * M}, {}, 9)
COUNTERS = lambda: {"m0": {"core_pending_commands": 0, "core_release_backlog": 0, "core_journal_seq": 9}}


def sweep(core, **kw):
    reader = core_expected.CoreReader(["java", "-jar", "b.jar", "dump"], ["java", "-jar", "b.jar", "order-dump"], ENV, 5,
                                      run=core.run)
    logs = []
    kw.setdefault("sleep", lambda s: None)
    kw.setdefault("counters_source", COUNTERS)
    result, code = core_expected.sweep(reader, kw.pop("funding", FUNDING), log=logs.append, **kw)
    return result, code, logs


def guard_clean_is_not_unreachable(code):
    """The guard: an unreachable core is never clean."""
    if code == 0:
        raise AssertionError("unreachable core reported as clean")


def guard_timeout_is_operational(code):
    if code == 3:
        raise AssertionError("CoreDump timeout reported as UNSTABLE")


def guard_one_instant(core_consistent_each_instant, code):
    if core_consistent_each_instant and code == 2:
        raise AssertionError("mismatch reported across two instants")


class CoreExpectedSide(unittest.TestCase):
    def test_clean_state_is_green(self):
        result, code, _ = sweep(FakeCore([CLEAN]))
        self.assertEqual(code, 0, json.dumps(result["checks"]))
        self.assertEqual(result["status"], "OK")
        self.assertIn("not the fixture oracle", result["statement"])
        self.assertEqual({c["name"]: c["status"] for c in result["checks"]},
                         {"conservation": "PASS", "locked_vs_holds": "PASS", "holds_live": "PASS", "order_holds": "PASS",
                          "non_negativity": "PASS", "core_counters": "PASS"})
        self.assertFalse(result["indeterminate"])

    def test_a_check_that_was_not_judged_is_never_green(self):
        # no core counters read: nothing is violated, and the sweep is INDETERMINATE with its own exit code, never OK
        result, code, _ = sweep(FakeCore([CLEAN]), counters_source=None)
        names = {c["name"]: c["status"] for c in result["checks"]}
        self.assertEqual((code, result["status"], names["core_counters"]), (4, "INDETERMINATE", "INDETERMINATE"))
        self.assertTrue(result["indeterminate"])
        # a counter missing on one member, and no funding source: the same
        partial = lambda: {"m0": COUNTERS()["m0"], "m1": {"core_pending_commands": 0}}
        result, code, _ = sweep(FakeCore([CLEAN]), counters_source=partial)
        self.assertEqual((code, result["status"]), (4, "INDETERMINATE"))
        result, code, _ = sweep(FakeCore([CLEAN]), funding=None)
        self.assertEqual((code, result["status"]), (4, "INDETERMINATE"))
        # a violation outranks it
        d, orders = CLEAN
        result, code, _ = sweep(FakeCore([(d, orders[1:])]), counters_source=None)
        self.assertEqual((code, result["status"], result["indeterminate"]), (2, "VIOLATED", True))
        print("\ncore expected side, a check not judged: exit 4 INDETERMINATE, never OK")

    def test_main_refuses_the_core_store_without_core_metrics(self):
        import contextlib
        import io
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = main([])
        self.assertEqual(code, 1)
        self.assertIn("money_check needs --core-metrics", err.getvalue())

    def test_a_hold_on_an_order_that_is_not_live_is_a_residual_hold(self):
        d, orders = CLEAN
        dead = [dict(orders[0], status="CANCELLED", remaining=0), orders[1]]
        result, code, _ = sweep(FakeCore([(d, dead)]))
        self.assertEqual(code, 2)
        texts = [core_expected.residual_text(r) for r in result["residual_holds"]]
        self.assertEqual(texts, [f"residual hold: user 1 asset 0 {100 * M}"])
        print("\ncore expected side, residual hold:", texts[0], "exit", code)

    def test_a_hold_of_a_vanished_order_and_a_live_order_without_hold(self):
        d, orders = CLEAN
        result, code, _ = sweep(FakeCore([(d, orders[1:] + [order(13, 1, "BUY", 1 * M, 1 * M)])]))
        self.assertEqual(code, 2)
        names = {c["name"]: c for c in result["checks"]}
        self.assertEqual(names["holds_live"]["drifts"][0]["orderId"], 11)
        self.assertEqual(names["order_holds"]["drifts"][0]["reason"], "live order without a hold")

    def test_a_live_hold_that_differs_from_the_recomputation(self):
        d = dump_doc([(1, 0, 900 * M, 101 * M), (2, 1, 5 * M, 5 * M)], [(11, 1, 0, 101 * M), (12, 2, 1, 5 * M)])
        result, code, _ = sweep(FakeCore([(d, CLEAN[1])]), funding=lambda: ({0: 1001 * M, 1: 10 * M}, {}, 9))
        self.assertEqual(code, 2)
        names = {c["name"]: c["status"] for c in result["checks"]}
        self.assertEqual(names["order_holds"], "FAIL")
        self.assertEqual(names["conservation"], "PASS")

    def test_a_partly_filled_buy_is_bounded_by_its_price_improvement(self):
        # BUY 10 @ 10, 4 filled at 9: the core holds 100 - 36 = 64 > 10 x 6 = 60 (price improvement held to the end)
        o = order(11, 1, "BUY", 10 * M, 10 * M, filled=4 * M, status="PARTIALLY_FILLED")
        d = dump_doc([(1, 0, 900 * M, 64 * M), (1, 1, 4 * M, 0)], [(11, 1, 0, 64 * M)])
        result, code, _ = sweep(FakeCore([(d, [o])]), funding=lambda: ({0: 964 * M, 1: 4 * M}, {}, 9))
        self.assertEqual(code, 0, json.dumps(result["checks"]))
        d2 = dump_doc([(1, 0, 900 * M, 59 * M), (1, 1, 4 * M, 0)], [(11, 1, 0, 59 * M)])
        _, code, _ = sweep(FakeCore([(d2, [o])]), funding=lambda: ({0: 959 * M, 1: 4 * M}, {}, 9))
        self.assertEqual(code, 2)   # below price x remaining: under-collateralized

    def test_conservation_against_the_money_history(self):
        _, code, _ = sweep(FakeCore([CLEAN]), funding=lambda: ({0: 1000 * M, 1: 10 * M}, {0: 1 * M}, 9))
        self.assertEqual(code, 2)

    def test_a_money_history_behind_the_core_is_not_judged(self):
        counters = COUNTERS
        result, code, _ = sweep(FakeCore([CLEAN]), funding=lambda: ({0: 1 * M}, {}, 7), counters_source=counters)
        names = {c["name"]: c for c in result["checks"]}
        self.assertEqual((code, result["status"], names["conservation"]["status"]), (4, "INDETERMINATE", "INDETERMINATE"))
        self.assertIn("journal 7 of 9", names["conservation"]["reason"])
        self.assertEqual(names["core_counters"]["status"], "PASS")
        _, code, _ = sweep(FakeCore([CLEAN]), funding=lambda: ({0: 1 * M}, {}, 9), counters_source=counters)
        self.assertEqual(code, 2)     # at the head the gap is judged

    def test_a_money_history_is_not_judged_without_the_core_journal_head(self):
        # the lag guard does not depend on the counters being read: no head, no judgement (a lagging history would
        # otherwise read as a conservation FAIL)
        no_head = lambda: {"m0": {"core_pending_commands": 0, "core_release_backlog": 0}}
        for counters in (None, no_head):
            with self.subTest(counters=counters):
                result, code, _ = sweep(FakeCore([CLEAN]), funding=lambda: ({0: 1 * M}, {}, 7), counters_source=counters)
                names = {c["name"]: c for c in result["checks"]}
                self.assertEqual((code, names["conservation"]["status"]), (4, "INDETERMINATE"))
                self.assertIn("was not read", names["conservation"]["reason"])

    def test_the_funding_source_is_read_inside_the_stable_window(self):
        # A deposit of 5 lands after the second dump and before the funding read that follows it: the core dumps still
        # show 1000, the money history already shows 1005. Read after the window this was a false conservation FAIL.
        reads = []

        def funding():
            reads.append(len(reads))
            late = len(reads) == 2          # the second read of the first attempt sees the deposit
            return ({0: (1005 if late else 1000) * M, 1: 10 * M}, {}, 9)
        result, code, logs = sweep(FakeCore([CLEAN]), funding=funding)
        self.assertEqual((code, result["status"]), (0, "OK"), json.dumps(result["checks"]))
        self.assertEqual([a["stable"] for a in result["attempts"]], [False, True])
        self.assertIn("the funding source changed", logs[0])
        self.assertEqual(len(reads), 4)      # two reads per attempt, none after the window
        # a funding source that never settles is UNSTABLE to the end, never judged
        moving = lambda: ({0: len(reads) * M}, {}, reads.append(0))
        print("\ncore expected side, a deposit next to the reads: 1 UNSTABLE attempt, then", result["status"])
        result, code, _ = sweep(FakeCore([CLEAN]), funding=moving, retries=3)
        self.assertEqual((code, result["status"]), (3, "UNSTABLE"))

    def test_zero_hold_users(self):
        result, code, _ = sweep(FakeCore([CLEAN]), zero_users=[(2, 2)])
        self.assertEqual(code, 2)
        self.assertEqual([c["users"] for c in result["checks"] if c["name"] == "zero_holds"], [[[2, 2]]])
        other, code2, _ = sweep(FakeCore([CLEAN]), zero_users=[(7, 9)])
        self.assertEqual((code2, [c["status"] for c in other["checks"] if c["name"] == "zero_holds"]), (0, ["PASS"]))
        none, _, _ = sweep(FakeCore([CLEAN]))
        self.assertNotIn("zero_holds", [c["name"] for c in none["checks"]])   # no flag, no check (the verdict asks for it)
        self.assertEqual([core_expected.residual_text(r) for r in result["residual_holds"]],
                         [f"residual hold: user 2 asset 1 {5 * M}"])

    def test_live_traffic_is_unstable_then_stable(self):
        moving = [(dump_doc([(1, 0, 900 * M - i, 100 * M)], [(11, 1, 0, 100 * M)]), CLEAN[1][:1]) for i in range(5)]
        still = [(dump_doc([(1, 0, 900 * M, 100 * M)], [(11, 1, 0, 100 * M)]), CLEAN[1][:1])]
        result, code, logs = sweep(FakeCore(moving + still * 10), funding=lambda: ({0: 1000 * M}, {}, 9), retries=5)
        unstable = [l for l in logs if l.startswith("UNSTABLE")]
        self.assertGreaterEqual(len(unstable), 2, logs)
        self.assertEqual((code, result["status"]), (0, "OK"))
        print("\ncore expected side, live traffic:", len(unstable), "UNSTABLE attempts, then", result["status"])

    def test_unstable_to_the_end_exits_3(self):
        moving = [(dump_doc([(1, 0, i, 0)], []), []) for i in range(100)]
        result, code, logs = sweep(FakeCore(moving), funding=lambda: ({}, {}, 9), retries=3)
        self.assertEqual((code, result["status"], len(logs)), (3, "UNSTABLE", 3))

    def test_coredump_exit_3_is_an_operational_error_never_unstable(self):
        with self.assertRaisesRegex(core_expected.OperationalError, "^CoreDump timeout"):
            sweep(FakeCore([CLEAN], dump_rc=3))
        with self.assertRaisesRegex(core_expected.OperationalError, "^CoreDump timeout"):
            sweep(FakeCore([CLEAN], timeout=True))

    def test_main_maps_an_unreachable_core_to_1(self):
        import contextlib
        import io
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        keys = []
        for name in ("tool", "admin"):
            p = os.path.join(tmp.name, name)
            with open(p, "w") as fh:
                fh.write("1:TOOL:00\n")
            os.chmod(p, 0o600)
            keys.append(p)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = main(["--tool-key-file", keys[0], "--admin-key-file", keys[1], "--core-bridge-jar",
                         os.path.join(tmp.name, "missing.jar"), "--core-bridge-sha256", "a" * 64,
                         "--core-metrics", "http://127.0.0.1:9/metrics"])
        self.assertEqual(code, 1)
        self.assertIn("could not be copied", err.getvalue())
        guard_clean_is_not_unreachable(code)
        self.assertIn("operational error", err.getvalue())

    def test_a_read_killed_at_the_bound_leaves_no_driver_directory(self):
        import subprocess
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        pidfile = os.path.join(tmp.name, "pid")
        script = ("import os,time; os.makedirs('/dev/shm/aeron-aedump-%d' % os.getpid()); "
                  f"open({pidfile!r}, 'w').write(str(os.getpid())); time.sleep(30)")
        with self.assertRaises(subprocess.TimeoutExpired):
            core_expected.run_child([sys.executable, "-c", script], timeout=2)
        with open(pidfile) as fh:
            pid = fh.read()
        self.assertFalse(os.path.exists(f"/dev/shm/aeron-aedump-{pid}"))

    # ---- the three controls: each switches a rule off in a test copy and must fail with its text

    def test_control_stability_reduced_to_the_markers(self):
        # Every instant is consistent (state a, then state b: order 12 cancelled, its hold released), the content
        # moves between the third and the fourth read while the markers stay equal: the reduced check judges the dump of
        # one instant against the orders of another.
        a = CLEAN
        b = (dump_doc([(1, 0, 900 * M, 100 * M), (2, 1, 10 * M, 0)], [(11, 1, 0, 100 * M)]),
             [order(11, 1, "BUY", 10 * M, 10 * M), order(12, 2, "SELL", 20 * M, 5 * M, status="CANCELLED")])
        states = [a, a, a] + [b] * 20
        _, code, _ = sweep(FakeCore(states, by_read=True))
        self.assertEqual(code, 0)
        guard_one_instant(True, code)   # the product check: content stability, no mismatch
        _, reduced, _ = sweep(FakeCore(states, by_read=True), stable=core_expected.markers_stable)
        with self.assertRaises(AssertionError) as caught:
            guard_one_instant(True, reduced)
        self.assertEqual(str(caught.exception), "mismatch reported across two instants")
        print("\nCONTROL stability reduced to the markers ->", caught.exception)

    def test_control_unreachable_mapped_to_clean(self):
        def sweep_copy():
            try:
                sweep(FakeCore([CLEAN], timeout=True))
            except core_expected.OperationalError:
                return 0    # the planted mistake: an unreachable core read as clean
            return 1
        with self.assertRaises(AssertionError) as caught:
            guard_clean_is_not_unreachable(sweep_copy())
        self.assertEqual(str(caught.exception), "unreachable core reported as clean")
        print("\nCONTROL unreachable mapped to clean ->", caught.exception)

    def test_a_dump_that_did_not_settle_is_read_again(self):
        core = FakeCore([CLEAN])
        real, seen = core.run, []

        def run(argv, **kw):
            seen.append(argv[-1])
            return Proc(5, "", "CoreDump: money moved faster than it could be read") if len(seen) == 1 else real(argv, **kw)
        core.run = run
        result, code, _ = sweep(core)
        self.assertEqual((code, result["status"]), (0, "OK"))
        self.assertEqual([a["stable"] for a in result["attempts"]], [False, True])

    def test_a_dump_that_never_settles_is_unstable(self):
        result, code, _ = sweep(FakeCore([CLEAN], dump_rc=5), retries=3)
        self.assertEqual((code, result["status"]), (3, "UNSTABLE"))

    def test_control_coredump_exit_3_passed_through(self):
        def sweep_copy():
            core = FakeCore([CLEAN], dump_rc=3)
            p = core.run(["java", "CoreDump"])
            return p.returncode     # the planted mistake: CoreDump's own exit code passed through
        with self.assertRaises(AssertionError) as caught:
            guard_timeout_is_operational(sweep_copy())
        self.assertEqual(str(caught.exception), "CoreDump timeout reported as UNSTABLE")
        print("\nCONTROL CoreDump exit 3 passed through ->", caught.exception)


class StrictAnswers(unittest.TestCase):
    """Both programs' answers are read strictly: an extra key, a missing key, a value that is not an integer, a second
    line or a count that is not the rows' is an operational error (exit 1), never a judged state."""

    def read(self, dump_out=None, orders_out=None, orders_rc=0):
        d, o = CLEAN
        outs = {"dump": dump_out if dump_out is not None else json.dumps(d),
                "order-dump": orders_out if orders_out is not None else
                json.dumps({"pages": 1, "count": len(o), "asOfLogPosition": 1, "orders": o})}
        run = lambda argv, **kw: Proc(orders_rc if argv[-1] == "order-dump" else 0, outs[argv[-1]], "refused")
        reader = core_expected.CoreReader(["j", "dump"], ["j", "order-dump"], ENV, 5, run=run)
        return reader.dump(), reader.orders()

    def test_the_clean_answers_are_read(self):
        dump, orders = self.read()
        self.assertEqual(len(dump["balances"]), 2)
        self.assertEqual(len(orders), 2)

    def test_a_dump_that_is_not_exactly_the_programs_is_refused(self):
        d, _ = CLEAN
        E = core_expected.OperationalError
        cases = {
            "an extra key": dict(d, verdict="exact"),
            "a missing key": {k: v for k, v in d.items() if k != "holds"},
            "the answer of bridge-cli 1": {k: d[k] for k in ("balances", "holds", "consumePosition", "lastAppliedTradeId")},
            "an extra balance key": dict(d, balances=[dict(d["balances"][0], reserved=0)]),
            "a missing hold key": dict(d, holds=[{k: v for k, v in d["holds"][0].items() if k != "remaining"}]),
            "a string number": dict(d, balances=[dict(d["balances"][0], available="900")]),
            "a fraction": dict(d, balances=[dict(d["balances"][0], locked=1.5)]),
            "a bool": dict(d, consumePosition=True),
        }
        for name, doc in cases.items():
            with self.subTest(name), self.assertRaises(E):
                self.read(dump_out=json.dumps(doc))
        with self.assertRaisesRegex(E, "printed 2 lines"):
            self.read(dump_out=json.dumps(d) + "\n" + json.dumps(d))

    def test_an_order_dump_that_is_not_exactly_the_programs_is_refused(self):
        _, o = CLEAN
        E = core_expected.OperationalError
        doc = {"pages": 1, "count": len(o), "asOfLogPosition": 1, "orders": o}
        cases = {
            "an extra key": dict(doc, outcome="OK"),
            "a wrong count": dict(doc, count=len(o) + 1),
            "an extra order key": dict(doc, orders=[dict(o[0], note="x"), o[1]]),
            "a missing order key": dict(doc, orders=[{k: v for k, v in o[0].items() if k != "hold_amount"}, o[1]]),
            "a status that is not a name": dict(doc, orders=[dict(o[0], status=3), o[1]]),
            "a price that is a string": dict(doc, orders=[dict(o[0], price="1"), o[1]]),
        }
        for name, d in cases.items():
            with self.subTest(name), self.assertRaises(E):
                self.read(orders_out=json.dumps(d))
        with self.assertRaisesRegex(E, "order-dump exited 4"):
            self.read(orders_rc=4)


    def _orders(self, orders):
        core = FakeCore([(CLEAN[0], orders)])
        return sweep(core)

    def test_names_outside_the_core_schema_refuse(self):
        # S2: a type, status, side or tif the schema does not name is refused, never read as the nearest kind
        for k, v in (("type", "PEGGED"), ("status", "WHATEVER"), ("side", "sell"), ("tif", "DAY"), ("status", "CANCELED")):
            with self.subTest(k=k, v=v):
                o = [dict(CLEAN[1][0], **{k: v}), CLEAN[1][1]]
                with self.assertRaisesRegex(core_expected.OperationalError, "not one of the core schema's names"):
                    self._orders(o)

    def test_repeated_rows_refuse(self):
        # S3: an order, a balance or a hold named twice in one read refuses
        with self.assertRaisesRegex(core_expected.OperationalError, "order-dump order 11 appears twice"):
            self._orders(CLEAN[1] + [CLEAN[1][0]])
        d = dump_doc([(1, 0, 900 * M, 100 * M), (1, 0, 900 * M, 100 * M)], [])
        with self.assertRaisesRegex(core_expected.OperationalError, "balance .* appears twice"):
            sweep(FakeCore([(d, [])]))
        d = dump_doc([(1, 0, 900 * M, 100 * M)], [(11, 1, 0, 50 * M), (11, 1, 0, 50 * M)])
        with self.assertRaisesRegex(core_expected.OperationalError, "hold .* appears twice"):
            sweep(FakeCore([(d, [])]))

    def test_a_key_named_twice_refuses(self):
        d, o = CLEAN
        raw = json.dumps(d)[:-1] + ', "holds": []}'
        run = lambda argv, **kw: Proc(0, raw if argv[-1] == "dump" else json.dumps(
            {"pages": 1, "count": len(o), "asOfLogPosition": 1, "orders": o}))
        rd = core_expected.CoreReader(["j", "dump"], ["j", "order-dump"], ENV, 5, run=run)
        with self.assertRaisesRegex(core_expected.OperationalError, "appears twice"):
            rd.dump()

class VerdictNumbers(unittest.TestCase):
    """A judged sweep carries the numbers it was judged on: per asset the core's total and the money history's
    deposits and withdrawals, and the journal position (the core's money journal head, the history head)."""

    def test_ok_carries_every_asset_and_the_position(self):
        result, code, _ = sweep(FakeCore([CLEAN]), funding=lambda: ({0: 1000 * M, 1: 10 * M}, {}, 9),
                                counters_source=COUNTERS)
        self.assertEqual((code, result["status"]), (0, "OK"))
        self.assertEqual(result["per_asset"], [{"assetId": 0, "total": 1000 * M, "deposits": 1000 * M, "withdrawals": 0},
                                               {"assetId": 1, "total": 10 * M, "deposits": 10 * M, "withdrawals": 0}])
        self.assertEqual(result["judged_at"], {"core_journal_seq": 9, "history_head": 9})

    def test_a_breach_carries_the_numbers_too(self):
        result, code, _ = sweep(FakeCore([CLEAN]), funding=lambda: ({0: 1000 * M, 1: 12 * M}, {1: M}, 9))
        self.assertEqual((code, result["status"]), (2, "VIOLATED"))
        self.assertIn({"assetId": 1, "total": 10 * M, "deposits": 12 * M, "withdrawals": M}, result["per_asset"])

    def test_a_core_and_history_with_no_asset_is_never_ok(self):
        empty = (dump_doc([], []), [])
        result, code, _ = sweep(FakeCore([empty]), funding=lambda: ({}, {}, 9))
        self.assertEqual((code, result["status"]), (4, "INDETERMINATE"))
        self.assertNotIn("per_asset", result)
        conservation = next(c for c in result["checks"] if c["name"] == "conservation")
        self.assertIn("nothing to judge", conservation["reason"])

    def test_a_history_behind_the_core_carries_its_numbers_and_is_not_judged(self):
        # A4: per_asset on every judged sweep; behind the core the numbers are shown and conservation is not judged
        result, code, _ = sweep(FakeCore([CLEAN]), funding=lambda: ({0: 1000 * M, 1: 10 * M}, {}, 8))
        self.assertEqual((code, result["status"]), (4, "INDETERMINATE"))
        self.assertEqual([r["assetId"] for r in result["per_asset"]], [0, 1])
        self.assertEqual(result["judged_at"], {"core_journal_seq": 9, "history_head": 8})

    def test_totals_beyond_2_63_are_exact(self):
        big = 2 ** 63 - 1
        d = dump_doc([(1, 0, big, 0), (2, 0, big, 0)], [])
        ok, code, _ = sweep(FakeCore([(d, [])]), funding=lambda: ({0: 2 * big}, {}, 9))
        self.assertEqual((code, ok["per_asset"][0]["total"]), (0, 2 * big))
        for dep in (2 * big - 1, 2 * big - 2 ** 64):   # one off, and a 2^64 wrap, both differ
            with self.subTest(dep=dep):
                self.assertEqual(sweep(FakeCore([(d, [])]), funding=lambda: ({0: dep}, {}, 9))[1], 2)

    def test_an_asset_on_one_side_only_differs(self):
        self.assertEqual(sweep(FakeCore([CLEAN]), funding=lambda: ({0: 1000 * M, 1: 10 * M, 7: 1}, {}, 9))[1], 2)
        self.assertEqual(sweep(FakeCore([CLEAN]), funding=lambda: ({0: 1000 * M}, {}, 9))[1], 2)

    def test_the_numbers_are_the_judged_attempts(self):
        # attempt 1 unstable with other funding, attempt 2 stable: per_asset and judged_at are attempt 2's
        calls = iter([({0: 1, 1: 1}, {}, 7), ({0: 2, 1: 2}, {}, 8), ({0: 1000 * M, 1: 10 * M}, {}, 9),
                      ({0: 1000 * M, 1: 10 * M}, {}, 9)])
        r, code, _ = sweep(FakeCore([CLEAN]), funding=lambda: next(calls))
        self.assertEqual(code, 0)
        self.assertEqual(r["judged_at"], {"core_journal_seq": 9, "history_head": 9})
        self.assertEqual(r["per_asset"][0]["deposits"], 1000 * M)

    def test_ok_needs_an_integer_history_head(self):
        # B1: a funding without its head is never OK, whatever else holds
        for head in (None, 9.0, "9", True):
            with self.subTest(head=head):
                result, code, _ = sweep(FakeCore([CLEAN]), funding=lambda: ({0: 1000 * M, 1: 10 * M}, {}, head))
                self.assertEqual((code, result["status"]), (4, "INDETERMINATE"))
                self.assertIsNone(result["judged_at"]["history_head"])
                cons = next(c for c in result["checks"] if c["name"] == "conservation")
                self.assertIn("no money history head", cons["reason"])

    def test_every_member_must_report_an_integer_journal_head(self):
        # S4: a member without core_journal_seq, or with one that is not an integer, leaves the head unknown
        ok = {"core_pending_commands": 0, "core_release_backlog": 0, "core_journal_seq": 9}
        for m1 in ({"core_pending_commands": 0, "core_release_backlog": 0},
                   dict(ok, core_journal_seq=9.0), dict(ok, core_journal_seq=float("nan")), dict(ok, core_journal_seq=True)):
            with self.subTest(m1=m1):
                result, code, _ = sweep(FakeCore([CLEAN]), funding=lambda: ({0: 1000 * M, 1: 10 * M}, {}, 9),
                                        counters_source=lambda: {"m0": dict(ok), "m1": m1})
                self.assertEqual((code, result["status"]), (4, "INDETERMINATE"))
                self.assertIsNone(result["judged_at"]["core_journal_seq"])
                cons = next(c for c in result["checks"] if c["name"] == "conservation")
                self.assertIn("m1", cons["reason"])

    def test_the_metrics_text_is_read_as_integers_only(self):
        text = "# HELP x\ncore_pending_commands 0\ncore_release_backlog 0\ncore_journal_seq 12\n"
        self.assertEqual(core_expected.counters_of(text),
                         {"core_pending_commands": 0, "core_release_backlog": 0, "core_journal_seq": 12})
        for bad in ("core_journal_seq 12.0", "core_journal_seq NaN", "core_journal_seq 1e3",
                    "core_journal_seq 12\ncore_journal_seq 13"):
            with self.subTest(bad=bad):
                self.assertNotIn("core_journal_seq", core_expected.counters_of("core_pending_commands 0\n" + bad + "\n"))


class FakePsql:
    """psql behind funding_from_history: the probe's answer, then the history statement's."""

    def __init__(self, has_totals, rows, rc=0):
        self.has_totals, self.rows, self.rc, self.sql = has_totals, rows, rc, []

    def run(self, argv, **kw):
        self.sql.append(argv[-1])
        if "to_regclass" in argv[-1]:
            return Proc(0, "1\n" if self.has_totals else "0\n")
        return Proc(self.rc, "\n".join(self.rows) + "\n", "ERROR: boom")


class CatalogConservation(unittest.TestCase):
    def test_zero_requires_stable_history_and_the_same_catalog_on_all_members(self):
        empty = (dump_doc([], [], 0, 0), [])
        metrics = dict(COUNTERS()["m0"], core_member_id=1, core_journal_seq=0, core_catalog_genesis_id=71,
                       core_catalog_assets=3, core_money_journal_enabled=1)
        def run(other, identity=(71, 3), head=0):
            return sweep(FakeCore([empty]), funding=lambda: ({}, {}, head, None, identity),
                         counters_source=lambda: {"m0": dict(metrics, core_member_id=0), "m1": other})
        result, code, _ = run(metrics)
        self.assertEqual(code, 0)
        self.assertEqual(result["catalog_genesis_id"], 71)
        self.assertEqual(result["per_asset"], [{"assetId": i, "deposits": 0, "withdrawals": 0, "total": 0}
                                               for i in range(3)])
        for field, value in (("core_member_id", 0), ("core_member_id", 2),
                             ("core_catalog_genesis_id", 72), ("core_catalog_assets", 2),
                             ("core_money_journal_enabled", 0), ("core_journal_seq", 1)):
            self.assertEqual(run(dict(metrics, **{field: value}))[1], 4)
        self.assertEqual(run({}, None)[1], 4)
        self.assertEqual(run(metrics, None)[1], 4)
        self.assertEqual(run(metrics, (71, 2))[1], 4)

    def test_catalog_is_part_of_the_same_history_statement(self):
        rows = ["C,71,3,0,0", "M,0,0,0,0", "N,0,0,0,0", "H,0,0,0,0"]
        def history(lines):
            return core_expected.funding_from_history("dsn", run=lambda argv, **kw:
                Proc(0, "3" if "to_regclass" in argv[-1] else "\n".join(lines)))
        self.assertEqual(history(rows), ({}, {}, 0, None, (71, 3)))
        intact = ["C,71,3,4,0", "M,0,0,0,0", "N,1,0,0,0", "H,4,0,0,0"]
        self.assertEqual(history(intact), ({}, {}, 4, None, (71, 3)))
        tail = ["C,71,3,2,0", "M,2,0,0,0", "N,3,0,0,0", "H,4,0,0,0"]
        self.assertEqual(history(tail)[3]["through_seq"], 2)
        for bad in ([tail[0], intact[1], *tail[2:]],  # no retention, missing prefix
                    [tail[0], *intact[1:]],          # missing middle
                    ["C,71,3,1,0", *tail[1:]],       # missing after retention
                    ["C,71,3,1,0", *rows[1:]]):      # a row at journal zero
            with self.assertRaises(core_expected.OperationalError):
                history(bad)
        for invalid in (rows + rows[:1], rows[:1] + rows[2:], rows[:-1], rows + ["J,1,2,7,1"]):
            with self.assertRaises(core_expected.OperationalError):
                history(invalid)


class MarketListing(unittest.TestCase):
    """A market listed on a running core: one money journal row of movement type 5 with no asset and no amount, and the
    catalog's asset count raised in the same transaction. The check's own statement runs on an in-memory database, so a
    filter dropped from it fails here."""

    def setUp(self):
        import sqlite3
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript(f"""
CREATE TABLE money_journal (journal_seq INTEGER PRIMARY KEY, movement_type INTEGER NOT NULL, asset_id INTEGER, amount INTEGER);
CREATE TABLE money_catalog (genesis_id INTEGER, asset_count INTEGER);
CREATE TABLE money_journal_pruned (through_seq INTEGER, totals_unknown_through INTEGER);
CREATE TABLE money_journal_pruned_totals (movement_type INTEGER, asset_id INTEGER, amount INTEGER, movements INTEGER);
INSERT INTO money_catalog VALUES (71, 2);
INSERT INTO money_journal_pruned VALUES (0, 0);
INSERT INTO money_journal VALUES (1, 2, 0, {1005 * M}), (2, 2, 1, {10 * M}), (3, 3, 0, {5 * M});""")

    def list_market(self, seq=4):
        self.db.execute("INSERT INTO money_journal VALUES (?, 5, NULL, NULL)", (seq,))

    def history(self):
        def run(argv, **kw):
            if "to_regclass" in argv[-1]:
                return Proc(0, "3\n")
            return Proc(0, "".join(",".join("" if v is None else str(v) for v in row) + "\n"
                                   for row in self.db.execute(argv[-1])))
        return core_expected.funding_from_history("dsn", run=run)

    def conservation(self, *core_assets, head=4):
        """The sweep against one member per given core_catalog_assets."""
        counters = {f"m{i}": dict(COUNTERS()["m0"], core_member_id=i, core_journal_seq=head, core_catalog_genesis_id=71,
                                  core_catalog_assets=n, core_money_journal_enabled=1)
                    for i, n in enumerate(core_assets)}
        result, code, _ = sweep(FakeCore([CLEAN]), funding=self.history, counters_source=lambda: counters)
        return result, code

    def test_the_listing_row_keeps_the_history_contiguous_and_enters_no_sum(self):
        sums = ({0: 1005 * M, 1: 10 * M}, {0: 5 * M})
        self.assertEqual(self.history(), (*sums, 3, None, (71, 2)))
        self.list_market()
        self.assertEqual(self.history(), (*sums, 4, None, (71, 2)))
        # between other movements, and above a retention mark
        self.db.execute(f"INSERT INTO money_journal VALUES (5, 2, 1, {M})")
        self.assertEqual(self.history(), ({0: 1005 * M, 1: 11 * M}, {0: 5 * M}, 5, None, (71, 2)))
        self.db.executescript(f"""DELETE FROM money_journal WHERE journal_seq <= 4; UPDATE money_journal_pruned SET through_seq = 4;
INSERT INTO money_journal_pruned_totals VALUES (2, 0, {1005 * M}, 1), (2, 1, {10 * M}, 1), (3, 0, {5 * M}, 1);""")
        self.assertEqual(self.history(), ({0: 1005 * M, 1: 11 * M}, {0: 5 * M}, 5,
                                          {"through_seq": 4, "movements": 3, "totals_unknown_through": 0}, (71, 2)))

    def test_a_missing_listing_row_is_a_hole(self):
        self.db.execute(f"INSERT INTO money_journal VALUES (5, 2, 1, {M})")
        with self.assertRaisesRegex(core_expected.OperationalError, "not contiguous"):
            self.history()

    def test_conservation_is_ok_after_a_listing_with_an_asset_nobody_holds(self):
        self.list_market()
        self.db.execute("UPDATE money_catalog SET asset_count = 3")
        result, code = self.conservation(3, 3, 3)
        self.assertEqual((code, result["status"]), (0, "OK"), json.dumps(result["checks"]))
        self.assertEqual(result["per_asset"][2], {"assetId": 2, "total": 0, "deposits": 0, "withdrawals": 0})

    def test_a_listing_seen_on_one_side_only_is_indeterminate(self):
        def not_judged(*core_assets, head=4):
            result, code = self.conservation(*core_assets, head=head)
            self.assertEqual((code, result["status"]), (4, "INDETERMINATE"), json.dumps(result["checks"]))
        not_judged(3, 3, 3)             # the core listed it, its row is not projected yet
        self.list_market()
        self.db.execute("UPDATE money_catalog SET asset_count = 3")
        not_judged(2, 2, 2, head=3)     # the history has it, no member's metrics show it yet
        not_judged(3, 2, 3)             # one member's metrics are behind


class PrunedMoneyHistory(unittest.TestCase):
    """Conservation over a money history that age retention has cut: the totals of the deleted deposits and
    withdrawals are added, the check says so, and a history cut without totals is not judged."""

    def test_a_schema_without_retention_is_read_as_before(self):
        psql = FakePsql(False, ["J,0,2,100000000000,3", "J,1,2,1000000000,1", "J,0,3,5,1", "H,9,0,0,0"])
        dep, wd, head, pruned = core_expected.funding_from_history("dsn", run=psql.run)
        self.assertEqual((dep, wd, head, pruned), ({0: 1000 * M, 1: 10 * M}, {0: 5}, 9, None))
        self.assertNotIn("money_journal_pruned", psql.sql[1])
        self.assertEqual(len(psql.sql), 2)      # the probe, then ONE statement for rows and head (one snapshot)

    def test_the_totals_of_the_deleted_movements_are_added(self):
        rows = ["J,0,2,500000000,1", "J,0,3,500000000,1", "H,7,0,0,0", "N,6,0,0,0",
                "T,0,2,110000000000,2", "T,0,3,10000000000,1", "T,1,2,1000000000,1", "M,5,0,0,0"]
        psql = FakePsql(True, rows)
        dep, wd, head, pruned = core_expected.funding_from_history("dsn", run=psql.run)
        self.assertEqual((dep, wd, head), ({0: 1105 * M, 1: 10 * M}, {0: 105 * M}, 7))
        self.assertEqual(pruned, {"through_seq": 5, "movements": 4, "totals_unknown_through": 0})
        self.assertIn("money_journal_pruned_totals", psql.sql[1])
        # judged, green, and the check says where part of the sum comes from
        counters = lambda: {"m0": {"core_pending_commands": 0, "core_release_backlog": 0, "core_journal_seq": 7}}
        result, code, _ = sweep(FakeCore([CLEAN]), funding=lambda: (dep, wd, head, pruned), counters_source=counters)
        cons = [c for c in result["checks"] if c["name"] == "conservation"][0]
        self.assertEqual((code, cons["status"]), (0, "PASS"), json.dumps(result["checks"]))
        self.assertEqual(cons["note"], "4 deposits and withdrawals at or below journal seq 5 come from the pruned totals "
                                       "(age retention deleted their rows)")
        self.assertEqual(cons["pruned"]["through_seq"], 5)
        import contextlib
        import io
        from money_check import print_core
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            print_core(result)
        self.assertIn("come from the pruned totals", out.getvalue())
        # control: the totals ignored (the check before it knew them): a false conservation FAIL on a healthy ledger
        dep0, wd0, head0, pruned0 = core_expected.funding_from_history("dsn", run=FakePsql(True, rows).run,
                                                                       pruned_totals=False)
        self.assertEqual((dep0, wd0), ({0: 5 * M}, {0: 5 * M}))
        _, code0, _ = sweep(FakeCore([CLEAN]), funding=lambda: (dep0, wd0, head0, pruned0), counters_source=counters)
        self.assertEqual(code0, 2)

    def test_a_mark_with_nothing_deleted_is_no_pruning(self):
        psql = FakePsql(True, ["J,0,2,100000000000,3", "H,3,0,0,0", "M,0,0,0,0"])
        self.assertIsNone(core_expected.funding_from_history("dsn", run=psql.run)[3])

    def test_a_history_cut_without_totals_is_not_judged(self):
        # an adopted database: rows start above the mark, and nothing knows what the deleted ones summed to
        psql = FakePsql(True, ["J,0,2,500000000,1", "H,7,0,0,0", "N,6,0,0,0", "M,5,5,0,0"])
        funding = core_expected.funding_from_history("dsn", run=psql.run)
        self.assertEqual(funding[3], {"through_seq": 5, "movements": 0, "totals_unknown_through": 5})
        counters = lambda: {"m0": {"core_pending_commands": 0, "core_release_backlog": 0, "core_journal_seq": 7}}
        result, code, _ = sweep(FakeCore([CLEAN]), funding=lambda: funding, counters_source=counters)
        cons = [c for c in result["checks"] if c["name"] == "conservation"][0]
        self.assertEqual((code, result["status"], cons["status"]), (4, "INDETERMINATE", "INDETERMINATE"))
        self.assertIn("at or below journal seq 5 and no totals of them", cons["reason"])
        self.assertEqual(cons["drifts"], [])

    def test_a_mark_or_totals_that_do_not_fit_the_stored_rows_are_not_judged(self):
        counters = lambda: {"m0": {"core_pending_commands": 0, "core_release_backlog": 0, "core_journal_seq": 7}}
        # a history rebuilt from journal seq 1 under the mark and totals of an earlier one: the totals would be counted
        # on top of the same movements stored again (a false FAIL), or hide a loss of exactly that size (a false PASS)
        rebuilt = ["J,0,2,100000000000,3", "J,1,2,1000000000,1", "H,7,0,0,0", "N,1,0,0,0", "T,0,2,110000000000,2", "M,5,0,0,0"]
        # totals rows left while the mark says nothing was deleted
        orphan = ["J,0,2,100000000000,3", "J,1,2,1000000000,1", "H,7,0,0,0", "N,1,0,0,0", "T,0,2,5,1", "M,0,0,0,0"]
        # rows missing right above the mark
        missing = ["J,0,2,500000000,1", "H,7,0,0,0", "N,7,0,0,0", "T,0,2,99500000000,2", "T,1,2,1000000000,1", "M,5,0,0,0"]
        for name, rows, part in (("rebuilt", rebuilt, "the first stored journal seq is 1, not 6"),
                                 ("orphan totals", orphan, "while the retention mark is 0"),
                                 ("missing above the mark", missing, "the first stored journal seq is 7, not 6")):
            with self.subTest(name):
                funding = core_expected.funding_from_history("dsn", run=FakePsql(True, rows).run)
                result, code, _ = sweep(FakeCore([CLEAN]), funding=lambda: funding, counters_source=counters)
                cons = [c for c in result["checks"] if c["name"] == "conservation"][0]
                self.assertEqual((code, cons["status"], cons["drifts"]), (4, "INDETERMINATE", []), json.dumps(cons))
                self.assertIn(part, cons["reason"])
        # "missing above the mark" adds up to the core's totals: without the rule it would have been a PASS
        dep, wd, head, pruned = core_expected.funding_from_history("dsn", run=FakePsql(True, missing).run)
        self.assertEqual((dep, wd), ({0: 1000 * M, 1: 10 * M}, {}))

    def test_an_answer_that_is_not_understood_is_operational(self):
        for rows in (["J,0,2,10"], ["X,0,2,10,1", "H,1,0,0,0"], ["J,0,2,ten,1", "H,1,0,0,0"], ["J,0,2,10,1"]):
            with self.subTest(rows=rows), self.assertRaises(core_expected.OperationalError):
                core_expected.funding_from_history("dsn", run=FakePsql(False, rows).run)
        with self.assertRaises(core_expected.OperationalError):
            core_expected.funding_from_history("dsn", run=FakePsql(False, [], rc=1).run)

    def test_a_funding_file_may_carry_the_mark(self):
        d = tempfile.mkdtemp()
        try:
            path = os.path.join(d, "funding.json")
            with open(path, "w") as fh:
                json.dump({"head": 9, "0": {"deposits": 1000 * M, "withdrawals": 0}, "1": {"deposits": 10 * M, "withdrawals": 0},
                           "pruned": {"through_seq": 5, "movements": 4, "totals_unknown_through": 5}}, fh)
            funding = core_expected.funding_from_file(path)
            self.assertEqual(funding[:3], ({0: 1000 * M, 1: 10 * M}, {0: 0, 1: 0}, 9))
            result, code, _ = sweep(FakeCore([CLEAN]), funding=lambda: funding)
            self.assertEqual(code, 4)       # totals unknown: not judged
            with open(path, "w") as fh:
                json.dump({"head": 9, "0": {"deposits": 1000 * M, "withdrawals": 0},
                           "1": {"deposits": 10 * M, "withdrawals": 0}}, fh)
            self.assertEqual(sweep(FakeCore([CLEAN]), funding=lambda: core_expected.funding_from_file(path))[1], 0)
            with open(path, "w") as fh:
                json.dump({"head": 9, "0": {"deposits": 1, "withdrawals": 0}, "pruned": {"through_seq": 5}}, fh)
            with self.assertRaises(core_expected.OperationalError):
                core_expected.funding_from_file(path)
            # a funding file without its head, or with a head that is not an integer, is refused (exit 1)
            for doc in ({"0": {"deposits": 1, "withdrawals": 0}}, {"head": None, "0": {"deposits": 1, "withdrawals": 0}},
                        {"head": 9.0, "0": {"deposits": 1, "withdrawals": 0}}, {"head": True},
                        {"head": 9, "0": {"deposits": 1}}, {"head": 9, "0": {"deposits": 1, "withdrawals": 0, "x": 1}},
                        {"head": 9, "x": {"deposits": 1, "withdrawals": 0}}):
                with self.subTest(doc=doc):
                    with open(path, "w") as fh:
                        json.dump(doc, fh)
                    with self.assertRaises(core_expected.OperationalError):
                        core_expected.funding_from_file(path)
            with open(path, "w") as fh:
                fh.write('{"head": 9, "head": 12, "0": {"deposits": 1, "withdrawals": 0}}')
            with self.assertRaisesRegex(core_expected.OperationalError, "appears twice"):
                core_expected.funding_from_file(path)
        finally:
            shutil.rmtree(d)


class TradingCore:
    """An exchange that never stands still: before every read it trades, places and cancels orders, and answers the
    reads from the state it is in. A dump answers balances and holds as they were at one position, and names it.
    ``deposit_at`` is a set of dump counts at which a deposit lands between the counters read before and the dump;
    ``not_settled`` a set of tries of the dump that find no single position."""

    USERS, SETTLED = range(1, 41), 4

    def __init__(self, seed=1, deposit_at=(), lag=0, steps=30, not_settled=()):
        import random
        self.rnd, self.deposit_at, self.lag, self.steps = random.Random(seed), set(deposit_at), lag, steps
        self.tries, self.not_settled = 0, set(not_settled)
        self.bal, self.holds, self.live, self.oid, self.dumps, self.sleeps, self.seen = {}, {}, {}, 100, 0, 0, 0
        self.journal = []                                     # (movement type, asset, amount), its seq is the index + 1
        for u in self.USERS:
            self.move(2, u, 0, 10000 * M)
            self.move(2, u, 1, 10000 * M)
        for _ in range(200):
            self.step()

    def move(self, kind, user, asset, amount):
        self.journal.append((kind, asset, amount))
        b = self.bal.setdefault((user, asset), [0, 0])
        b[0] += amount if kind == 2 else -amount

    def place(self, user, side, price, qty):
        o = order(self.oid, user, side, price, qty)
        self.oid += 1
        asset, amount = o["hold_asset"], o["hold_amount"]
        if self.bal[(user, asset)][0] < amount:
            return
        self.bal[(user, asset)][0] -= amount
        self.bal[(user, asset)][1] += amount
        self.holds[o["order"]], self.live[o["order"]] = [user, asset, amount], o

    def close(self, oid):
        user, asset, amount = self.holds.pop(oid)
        self.live.pop(oid)
        self.bal[(user, asset)][1] -= amount
        return user, asset, amount

    def step(self):
        kind = self.rnd.random()
        # users 1 and 2 are left alone: what stands still is there to be judged
        user = self.rnd.randrange(3, 41)
        mine = [o for o in self.live if self.live[o]["user"] > 2]
        if kind < 0.5 or not mine:
            self.place(user, self.rnd.choice(("BUY", "SELL")), self.rnd.randrange(1, 9) * M, self.rnd.randrange(1, 20) * M)
        elif kind < 0.7:
            u, a, amount = self.close(self.rnd.choice(mine))
            self.bal[(u, a)][0] += amount
        else:                                                 # a trade: the order fills against another user's balance
            oid = self.rnd.choice(mine)
            o = self.live[oid]
            quote = o["price"] * o["quantity"] // M
            pays, amount = (1, o["quantity"]) if o["side"] == "BUY" else (0, quote)
            if user == o["user"] or self.bal[(user, pays)][0] < amount:
                return
            u, a, held = self.close(oid)
            self.bal[(user, a)][0] += held
            self.bal[(user, pays)][0] -= amount
            self.bal[(u, pays)][0] += amount
            self.journal.append((self.SETTLED, 0, 0))

    def trade(self):
        for _ in range(self.steps):
            self.step()

    def rows(self):
        return [(u, a, av, lk) for (u, a), (av, lk) in self.bal.items() if av or lk]

    def run(self, argv, **kw):
        self.trade()
        if argv[-1] == "order-dump":
            orders = list(self.live.values())
            return Proc(0, json.dumps({"pages": 1, "count": len(orders), "asOfLogPosition": 1, "orders": orders}))
        self.tries += 1
        if self.tries in self.not_settled:
            return Proc(core_expected.DUMP_NOT_SETTLED, "", "money moved faster than one position could be read")
        self.dumps += 1
        if self.dumps in self.deposit_at:
            self.move(2, 5, 0, 7 * M)
        doc = dump_doc(self.rows(), [(o, u, a, r) for o, (u, a, r) in self.holds.items()], self.dumps, self.dumps)
        doc.update(journalSeq=len(self.journal), asOfLogPosition=self.dumps, ledgerChangedAt=self.dumps)
        self.trade()
        return Proc(0, json.dumps(doc))

    def counters(self):
        return {"m0": {"core_pending_commands": 3, "core_release_backlog": 0, "core_journal_seq": len(self.journal)},
                "m1": {"core_pending_commands": 1, "core_release_backlog": 0, "core_journal_seq": len(self.journal) - 1}}

    def history(self, window=None, moved=None):
        """The money history, ``lag`` movements behind the core until it has been waited for."""
        head = len(self.journal) - max(0, self.lag - self.sleeps * 10)
        low, high = window or (0, head)
        sums = {2: {}, 3: {}}
        for seq, (kind, asset, amount) in enumerate(self.journal[:head], 1):
            if kind in sums and seq <= high:
                sums[kind][asset] = sums[kind].get(asset, 0) + amount
            if kind in sums and low < seq <= high and moved is not None:
                moved.add(asset)
        return sums[2], sums[3], head, None

    def sleep(self, _):
        self.sleeps += 1

    def sweep(self, **kw):
        kw.setdefault("funding_through", self.history)
        return sweep(self, funding=self.history, counters_source=self.counters, sleep=self.sleep, **kw)


class WhileTrading(unittest.TestCase):
    """The sweep of an exchange that never stands still."""

    def names(self, result):
        return {c["name"]: c["status"] for c in result["checks"]}

    def test_the_check_that_needs_a_still_exchange_never_answers(self):
        """The control: the check as it was."""
        result, code, _ = TradingCore().sweep(funding_through=None)
        self.assertEqual((code, result["status"], result["checks"]), (3, "UNSTABLE", []))

    def test_a_trading_exchange_is_judged(self):
        for seed in range(40):
            with self.subTest(seed=seed):
                core = TradingCore(seed)
                result, code, _ = core.sweep()
                self.assertEqual((code, result["status"], result["judged_by"]), (0, "OK", "position"), result["checks"])
                names = self.names(result)
                self.assertEqual((names["conservation"], names["non_negativity"]), ("PASS", "PASS"))
                self.assertEqual((names["locked_vs_holds"], names["core_counters"]), ("PASS", "PARTIAL"))
                self.assertLessEqual({names["holds_live"], names["order_holds"]}, {"PASS", "PARTIAL"})
                self.assertIn(len(result["attempts"]), (2, 3))
                self.assertGreaterEqual(result["judged_at"]["history_head"], result["judged_at"]["core_journal_seq"])
                for r in result["per_asset"]:
                    self.assertEqual(r["total"], r["deposits"] - r["withdrawals"])
                    self.assertGreater(r["total"], 0)

    def test_missing_and_extra_money_is_found_while_trading(self):
        for asset, gap in ((0, -1), (1, 5 * M)):
            with self.subTest(asset=asset, gap=gap):
                core = TradingCore(3)
                core.bal[(1, asset)][0] += gap                # one smallest unit is enough
                result, code, _ = core.sweep()
                self.assertEqual((code, result["status"], len(result["attempts"])), (2, "VIOLATED", 3))
                self.assertEqual([(d["check"], d["assetId"], d["gap"]) for c in result["checks"] for d in c["drifts"]],
                                 [("conservation", asset, gap)])

    def test_a_leak_that_grows_is_found(self):
        core = TradingCore(4)
        real = core.trade
        def leaking():
            real()
            core.bal[(1, 0)][0] -= 1
        core.trade = leaking
        self.assertEqual(core.sweep()[1], 2)

    def test_a_difference_one_attempt_shows_is_not_reported(self):
        core, real = TradingCore(5), core_expected.CoreReader.dump
        def once(reader):
            doc = real(reader)
            if core.dumps == 2:
                doc["balances"][0] = (*doc["balances"][0][:2], doc["balances"][0][2] + 1, doc["balances"][0][3])
            return doc
        with mock.patch.object(core_expected.CoreReader, "dump", once):
            result, code, _ = core.sweep()
        self.assertEqual((code, result["status"]), (0, "OK"))

    def test_holds_that_stand_still_are_judged(self):
        def still(core):
            core.place(1, "BUY", 2 * M, 3 * M)
            return core.oid - 1
        core = TradingCore(6)
        still(core)
        self.assertEqual(core.sweep()[1], 0)
        for fault, check in (("residual", "holds_live"), ("missing", "order_holds"), ("amount", "order_holds"),
                             ("locked", "locked_vs_holds")):
            with self.subTest(fault=fault):
                core = TradingCore(6)
                oid = still(core)
                if fault == "residual":
                    del core.live[oid]
                elif fault == "missing":
                    core.close(oid)
                    core.live[oid] = order(oid, 1, "BUY", 2 * M, 3 * M)
                    core.bal[(1, 0)][0] += 6 * M
                elif fault == "amount":
                    core.holds[oid][2] += 1
                    core.bal[(1, 0)] = [core.bal[(1, 0)][0] - 1, core.bal[(1, 0)][1] + 1]
                else:
                    core.bal[(1, 0)] = [core.bal[(1, 0)][0] - 1, core.bal[(1, 0)][1] + 1]
                result, code, _ = core.sweep()
                self.assertEqual(code, 2, result["checks"])
                self.assertEqual({d["check"] for c in result["checks"] for d in c["drifts"]}, {check})

    def test_a_negative_balance_needs_no_second_look(self):
        core = TradingCore(7)
        core.bal[(1, 0)][0] -= 20000 * M
        core.bal[(2, 0)][0] += 20000 * M
        result, code, _ = core.sweep()
        self.assertEqual((code, len(result["attempts"])), (2, 1))
        self.assertEqual({d["check"] for c in result["checks"] for d in c["drifts"]}, {"non_negativity"})

    def test_a_deposit_inside_the_window_is_read_again(self):
        # the history says that asset 0 moved inside the window in every attempt: nothing is judged, nothing is
        # reported as a difference
        real = core_expected.funding_at
        def moving(*a):
            funding, moved = real(*a)
            return funding, {*moved, 0}
        with mock.patch.object(core_expected, "funding_at", moving):
            result, code, _ = TradingCore(8).sweep()
        self.assertEqual((code, result["status"]), (4, "INDETERMINATE"))
        c = result["checks"][0]
        self.assertEqual((c["name"], c["drifts"]), ("conservation", []))
        self.assertIn("a deposit or withdrawal was booked while the balances were read: asset 0", c["reason"])

    def test_a_history_behind_the_core_is_waited_for(self):
        core = TradingCore(9, lag=200)
        self.assertEqual(core.sweep()[1], 0)
        self.assertGreaterEqual(core.sleeps, 20)
        result, code, _ = TradingCore(9, lag=10 ** 6).sweep()
        self.assertEqual((code, result["status"]), (4, "INDETERMINATE"))
        self.assertIn("the money history is behind the core", result["checks"][0]["reason"])

    def test_a_dump_that_names_its_position_is_judged_there(self):
        for seed in range(10):
            core = TradingCore(seed, deposit_at=(2, 4))
            result, code, _ = core.sweep()
            self.assertEqual((code, len(result["attempts"])), (0, 2), result["checks"])
            self.assertEqual(self.names(result)["locked_vs_holds"], "PASS")

    def test_an_attempt_without_a_dump_counts_and_is_not_judged(self):
        # tries of the dump: an attempt that settles takes two, one that does not takes one
        settled = "not_settled"
        for tries, want in (((1,), [0, 1, 1]), ((1, 4), [0, 1, 0, 1]), ((1, 2, 3, 4), [0, 0, 0, 0, 1])):
            with self.subTest(tries=tries):
                result, code, _ = TradingCore(3, not_settled=tries).sweep()
                self.assertEqual((code, result["status"]), (0, "OK"), result["checks"])
                self.assertEqual([int(settled not in a) for a in result["attempts"]], want)
        result, code, _ = TradingCore(3, not_settled=range(1, 99)).sweep()
        self.assertEqual((code, result["status"], len(result["attempts"]), result["checks"]), (3, "UNSTABLE", 5, []))

    def test_missing_money_is_found_between_attempts_without_a_dump(self):
        def missing(tries):
            core = TradingCore(3, not_settled=tries)
            core.bal[(1, 0)][0] -= 1
            return core.sweep()
        # two attempts with a dump are not enough to report it, and it is no clean answer either
        result, code, _ = missing((1, 2, 5))
        self.assertEqual((code, result["status"], len(result["attempts"])), (3, "UNSTABLE", 5))
        result, code, _ = missing((1, 4))
        self.assertEqual((code, result["status"], len(result["attempts"])), (2, "VIOLATED", 5))
        self.assertEqual([(d["check"], d["assetId"], d["gap"]) for c in result["checks"] for d in c["drifts"]],
                         [("conservation", 0, -1)])

    def test_the_last_attempt_is_the_last_with_an_attempt_that_had_no_dump(self):
        """An order hold that only the last attempt shows is the core moving between two reads. The last attempt is
        known by its number, not by how many attempts could be judged."""
        for tries in ((), (1,)):
            with self.subTest(tries=tries):
                core, real, judged = TradingCore(5, not_settled=tries), core_expected.judge_moving, []
                def judge(*a, **kw):
                    checks, residual, live = real(*a, **kw)
                    judged.append(1)
                    by = {c["name"]: c for c in checks}
                    if len(judged) == 5 - len(tries):
                        by["holds_live"].update(status="FAIL", drifts=[core_expected._drift(
                            "holds_live", orderId=1, userId=1, assetId=0, actual=1, expected=0, gap=1, reason="no live order")])
                    else:
                        by["conservation"].update(status="INDETERMINATE", reason="a deposit")
                    return checks, residual, live
                with mock.patch.object(core_expected, "judge_moving", judge):
                    result, code, _ = core.sweep()
                self.assertEqual((code, result["status"], len(result["attempts"])), (0, "OK", 5), result["checks"])
                self.assertEqual(self.names(result)["holds_live"], "PARTIAL")

    def test_a_member_without_a_head_leaves_it_unjudged(self):
        core = TradingCore(10)
        full = core.counters
        core.counters = lambda: {k: {n: v for n, v in m.items() if k == "m0" or n != "core_journal_seq"}
                                 for k, m in full().items()}
        self.assertEqual(core.sweep()[1], 3)

    def test_the_window_is_part_of_the_one_history_statement(self):
        psql, moved = FakePsql(True, ["J,0,2,500,1", "W,0,0,0,1", "H,9,0,0,0", "N,1,0,0,0", "M,0,0,0,0"]), set()
        self.assertEqual(core_expected.funding_from_history("dsn", run=psql.run, window=(4, 7), moved=moved),
                         ({0: 500}, {}, 9, None))
        self.assertEqual((moved, len(psql.sql)), ({0}, 2))
        self.assertIn("journal_seq <= 7 GROUP BY 2, 3", psql.sql[1])
        self.assertIn("journal_seq > 4 AND journal_seq <= 7", psql.sql[1])
        psql = FakePsql(True, ["H,9,0,0,0", "N,9,0,0,0", "M,8,0,0,0"])
        pruned = core_expected.funding_from_history("dsn", run=psql.run, window=(4, 7), moved=moved)[3]
        self.assertIn("above the position 7", pruned["inconsistent"])




class HistoryThatBeginsLater(unittest.TestCase):
    """A money history whose first movements are lost and that an operator began at journal seq 6: not judged until the
    core's totals were accepted, judged to the last unit from then on, and never without saying since when."""

    # the core holds 1000 and 10; 5 came in and 5 went out from seq 6 on, so it held 1000 and 10 right before it
    ROWS = ["J,0,2,500000000,1", "J,0,3,500000000,1", "H,7,0,0,0", "N,6,0,0,0", "M,5,5,0,0", "C,71,2,2,0",
            "B,71,0,1700000000000001,0"]
    BEGUN = ROWS + ["S,6,0,0,0"]
    ACCEPTED = ROWS + ["S,6,7,1700000060000001,0", f"O,0,0,{1000 * M},0", f"O,1,0,{10 * M},0"]
    SINCE = "2023-11-14T22:14:21Z"      # the accepted movement's time, to the second above

    @staticmethod
    def history(rows):
        return core_expected.funding_from_history("dsn", run=lambda argv, **kw:
            Proc(0, "7" if "to_regclass" in argv[-1] else "\n".join(rows)))

    @staticmethod
    def counters(head=7, assets=2):
        return {"m0": {"core_pending_commands": 0, "core_release_backlog": 0, "core_journal_seq": head, "core_member_id": 0,
                       "core_catalog_genesis_id": 71, "core_catalog_assets": assets, "core_money_journal_enabled": 1}}

    def judged(self, rows, state=CLEAN, **core):
        funding = self.history(rows)
        result, code, _ = sweep(FakeCore([state]), funding=lambda: funding, counters_source=lambda: self.counters(**core))
        return result, code, [c for c in result["checks"] if c["name"] == "conservation"][0]

    def test_without_accepted_totals_it_is_not_judged_and_says_where_it_begins(self):
        result, code, check = self.judged(self.BEGUN)
        self.assertEqual((code, check["status"], check["drifts"]), (4, "INDETERMINATE", []), json.dumps(check))
        self.assertIn("begins at journal seq 6 (2023-11-14T22:13:21Z)", check["reason"])
        self.assertIn("the core's totals were not accepted", check["reason"])
        self.assertEqual(result["history_start"], {"first_seq": 6, "first_time_us": 1700000000000001, "totals_seq": None,
                                                   "proven_from_us": None})

    def test_with_accepted_totals_it_passes_and_always_says_since_when(self):
        result, code, check = self.judged(self.ACCEPTED)
        self.assertEqual((code, check["status"]), (0, "PASS"), json.dumps(check))
        self.assertIn(f"cannot be proven before {self.SINCE}", check["note"])
        self.assertEqual(result["history_start"]["proven_from_us"], 1700000060000001)
        self.assertEqual(result["per_asset"][0], {"assetId": 0, "total": 1000 * M, "deposits": 5 * M,
                                                  "withdrawals": 5 * M, "at_start": 1000 * M})
        import contextlib
        import io
        from money_check import print_core
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            print_core(result)
        self.assertIn(f"nothing before {self.SINCE} is proven", out.getvalue())

    def test_one_smallest_unit_either_way_is_found_after_the_start(self):
        for asset, unit in ((0, 1), (0, -1), (1, 1), (1, -1)):
            with self.subTest(asset=asset, unit=unit):
                rows = [r for r in self.ACCEPTED if not r.startswith(f"O,{asset},")]
                rows.append(f"O,{asset},0,{(1000 if asset == 0 else 10) * M + unit},0")
                result, code, check = self.judged(rows)
                self.assertEqual((code, check["status"]), (2, "FAIL"))
                self.assertEqual([(d["assetId"], d["gap"]) for d in check["drifts"]], [(asset, -unit)])
                self.assertIn(f"cannot be proven before {self.SINCE}", check["note"])

    def test_the_text_stays_when_retention_deleted_movements_above_the_start(self):
        rows = ["J,0,3,500000000,1", "H,7,0,0,0", "N,7,0,0,0", "M,6,5,0,0", "T,0,2,500000000,1", "C,71,2,1,0",
                *self.ACCEPTED[6:]]
        _, code, check = self.judged(rows)
        self.assertEqual((code, check["status"]), (0, "PASS"), json.dumps(check))
        self.assertIn(f"cannot be proven before {self.SINCE}", check["note"])
        self.assertIn("1 deposits and withdrawals at or below journal seq 6 come from the pruned totals", check["note"])

    def test_a_start_that_does_not_belong_to_the_history_is_not_judged(self):
        swap = lambda old, *new: [r for r in self.ACCEPTED if r != old] + list(new)
        for name, rows, part in (
                ("another genesis", swap("B,71,0,1700000000000001,0", "B,72,0,1700000000000001,0"), "genesis 72"),
                ("the mark names another movement", swap("M,5,5,0,0", "M,5,4,0,0"), "not 5"),
                ("accepted past the head", swap("S,6,7,1700000060000001,0", "S,6,8,1700000060000001,0"), "journal seq 8"),
                ("accepted before the start", swap("S,6,7,1700000060000001,0", "S,6,5,1700000060000001,0"), "journal seq 5"),
                ("an asset without a total", swap(f"O,1,0,{10 * M},0"), "each of the 2 assets"),
                ("a total of no asset", swap("", "O,2,0,0,0"), "each of the 2 assets"),
                ("amounts nobody accepted", self.BEGUN + ["O,0,0,1,0"], "without accepted totals")):
            with self.subTest(name):
                _, code, check = self.judged(rows)
                self.assertEqual((code, check["status"], check["drifts"]), (4, "INDETERMINATE", []), json.dumps(check))
                self.assertIn(part, check["reason"])

    def test_an_incomplete_or_doubled_start_is_operational(self):
        for rows in (self.ROWS, self.ROWS[:-1] + ["S,6,0,0,0"], self.BEGUN + ["S,6,0,0,0"],
                     self.ACCEPTED + [f"O,0,0,{1000 * M},0"]):
            with self.subTest(rows=rows), self.assertRaises(core_expected.OperationalError):
                self.history(rows)

    def test_an_asset_listed_after_the_totals_began_at_zero(self):
        core = {"head": 8, "assets": 3}
        listed = [{"H,7,0,0,0": "H,8,0,0,0", "C,71,2,2,0": "C,71,3,3,0"}.get(r, r) for r in self.ACCEPTED]
        result, code, check = self.judged(listed, **core)
        self.assertEqual((code, check["status"]), (0, "PASS"), json.dumps(check))
        self.assertEqual(result["per_asset"][2], {"assetId": 2, "total": 0, "deposits": 0, "withdrawals": 0, "at_start": 0})
        # a deposit of it that the core does not hold is found
        self.assertEqual(self.judged(listed + ["J,2,2,5,1"], **core)[1], 2)
        # totals with an asset left out between the others are not judged
        holed = [r for r in listed if not r.startswith("O,1,")] + ["O,2,0,0,0"]
        _, code, check = self.judged(holed, **core)
        self.assertEqual((code, check["status"]), (4, "INDETERMINATE"))
        self.assertIn("do not name each", check["reason"])

    def test_a_begun_history_that_is_still_empty_is_not_judged(self):
        rows = ["H,0,0,0,0", "N,0,0,0,0", "M,5,5,0,0", "C,71,2,0,0", "B,71,0,1700000000000001,0", "S,6,0,0,0"]
        _, code, check = self.judged(rows)
        self.assertEqual((code, check["status"]), (4, "INDETERMINATE"))
        self.assertIn("holds no movement yet", check["reason"])

    def test_a_history_since_genesis_answers_as_before(self):
        rows = [f"J,0,2,{1000 * M},1", f"J,1,2,{10 * M},1", "H,7,0,0,0", "N,1,0,0,0", "M,0,0,0,0", "C,71,2,7,0"]
        result, code, check = self.judged(rows)
        self.assertEqual((code, check["status"]), (0, "PASS"), json.dumps(check))
        self.assertNotIn("history_start", result)
        self.assertNotIn("note", check)
        self.assertNotIn("at_start", result["per_asset"][0])


class LostStartCore(TradingCore):
    """An exchange that never stands still and whose money history begins at journal seq FIRST: what came in and went out
    before it is lost. ``accept`` records the core's totals the way an operator does, from an answer of the check."""

    FIRST = 61
    TIME = 1700000000000001

    def __init__(self, seed=1, accepted=True, **kw):
        super().__init__(seed, **kw)
        self.move(2, 5, 0, 9 * M)
        self.move(3, 5, 1, 4 * M)
        self.accepted = None
        if accepted:
            self.accept(len(self.journal), self.totals(len(self.journal)))

    def totals(self, seq, since=1):
        out = {0: 0, 1: 0}
        for kind, asset, amount in self.journal[since - 1:seq]:
            out[asset] += {2: amount, 3: -amount}.get(kind, 0)
        return out

    def accept(self, seq, totals):
        after = self.totals(seq, self.FIRST)
        self.accepted = (seq, {a: totals[a] - after[a] for a in totals})

    def counters(self):
        return {url: dict(v, core_member_id=i, core_catalog_genesis_id=71, core_catalog_assets=2, core_money_journal_enabled=1)
                for i, (url, v) in enumerate(sorted(super().counters().items()))}

    def history(self, window=None, moved=None):
        head = len(self.journal) - max(0, self.lag - self.sleeps * 10)
        low, high = window or (0, head)
        kept = [(seq, *m) for seq, m in enumerate(self.journal[:head], 1) if seq >= self.FIRST and m[0] in (2, 3)]
        rows = [f"J,{a},{kind},{amount},1" for seq, kind, a, amount in kept if seq <= high]
        rows += [f"W,{a},0,0,1" for seq, _, a, _ in kept if window and low < seq <= high]
        cut = self.FIRST - 1
        rows += [f"H,{head},0,0,0", f"N,{self.FIRST},0,0,0", f"M,{cut},{cut},0,0", f"C,71,2,{head - cut},0",
                 f"B,71,0,{self.TIME},0"]
        seq, amounts = self.accepted or (0, {})
        rows += [f"S,{self.FIRST},{seq},{self.TIME + 60_000_000 if seq else 0},0"]
        rows += [f"O,{a},0,{v},0" for a, v in amounts.items()]
        return core_expected.funding_from_history("dsn", run=lambda argv, **kw: Proc(
            0, "7" if "to_regclass" in argv[-1] else "\n".join(rows)), window=window, moved=moved)


class WhileTradingOverALaterStart(unittest.TestCase):
    """Both at once: an exchange that never stands still, over a money history that begins later."""

    SINCE = HistoryThatBeginsLater.SINCE

    def test_a_healthy_exchange_passes_and_says_since_when(self):
        for seed in range(20):
            with self.subTest(seed=seed):
                result, code, _ = LostStartCore(seed).sweep()
                self.assertEqual((code, result["status"], result["judged_by"]), (0, "OK", "position"), result["checks"])
                begins = dict(result["history_start"])
                self.assertGreaterEqual(begins.pop("totals_seq"), 82)
                self.assertEqual(begins, {"first_seq": 61, "first_time_us": LostStartCore.TIME,
                                          "proven_from_us": LostStartCore.TIME + 60_000_000})
                self.assertIn(f"cannot be proven before {self.SINCE}", result["checks"][0]["note"])
                self.assertEqual(result["catalog_genesis_id"], 71)
                for r in result["per_asset"]:
                    self.assertGreater(r["at_start"], 0)
                    self.assertEqual(r["total"], r["at_start"] + r["deposits"] - r["withdrawals"])

    def test_one_smallest_unit_is_found_and_the_answer_still_says_since_when(self):
        for asset, gap in ((0, -1), (0, 1), (1, -1), (1, 1)):
            with self.subTest(asset=asset, gap=gap):
                core = LostStartCore(3)
                core.bal[(1, asset)][0] += gap
                result, code, _ = core.sweep()
                self.assertEqual((code, result["status"], len(result["attempts"])), (2, "VIOLATED", 3))
                self.assertEqual([(d["check"], d["assetId"], d["gap"]) for c in result["checks"] for d in c["drifts"]],
                                 [("conservation", asset, gap)])
                self.assertEqual(result["history_start"]["first_seq"], 61)
                self.assertIn(f"cannot be proven before {self.SINCE}", result["checks"][0]["note"])

    def test_a_leak_and_a_residual_hold_are_found(self):
        core = LostStartCore(4)
        real = core.trade
        def leaking():
            real()
            core.bal[(1, 0)][0] -= 1
        core.trade = leaking
        self.assertEqual(core.sweep()[1], 2)
        core = LostStartCore(6)
        core.place(1, "BUY", 2 * M, 3 * M)
        del core.live[core.oid - 1]
        result, code, _ = core.sweep()
        self.assertEqual((code, {d["check"] for c in result["checks"] for d in c["drifts"]}), (2, {"holds_live"}))

    def test_the_totals_of_a_check_while_trading_can_be_accepted(self):
        core = LostStartCore(5, accepted=False)
        result, code, _ = core.sweep()
        self.assertEqual((code, result["status"], result["judged_by"]), (4, "INDETERMINATE", "position"))
        self.assertEqual(len(result["attempts"]), 2)      # more attempts cannot change it
        self.assertEqual((result["history_start"]["totals_seq"], result["history_start"]["proven_from_us"]), (None, None))
        self.assertIn("the core's totals were not accepted", result["checks"][0]["reason"])
        self.assertNotIn("at_start", result["per_asset"][0])
        at = result["judged_at"]["core_journal_seq"]
        accepted = {r["assetId"]: r["total"] for r in result["per_asset"]}
        self.assertEqual(accepted, core.totals(at))
        core.accept(at, accepted)
        core.move(2, 7, 0, 3 * M)
        result, code, _ = core.sweep()
        self.assertEqual((code, result["status"]), (0, "OK"), result["checks"])
        core.bal[(1, 0)][0] -= 1
        self.assertEqual(core.sweep()[1], 2)

    def test_totals_offered_beside_a_deposit_are_those_of_the_named_position(self):
        # a deposit right before every dump: the dump names the position its balances belong to
        core = LostStartCore(8, accepted=False, deposit_at=range(1, 99))
        result, code, _ = core.sweep()
        self.assertEqual((code, len(result["attempts"])), (4, 2))
        self.assertEqual({r["assetId"]: r["total"] for r in result["per_asset"]},
                         core.totals(result["judged_at"]["core_journal_seq"]))

    def test_a_history_behind_the_core_is_waited_for(self):
        core = LostStartCore(9, lag=20)
        self.assertEqual(core.sweep()[1], 0)
        self.assertGreater(core.sleeps, 0)


def pg_bin():
    """The newest PostgreSQL server binaries (MONEY_CHECK_PG_BIN, or /usr/lib/postgresql/<n>/bin), or None."""
    env = os.environ.get("MONEY_CHECK_PG_BIN")
    if env:
        return env if os.access(os.path.join(env, "initdb"), os.X_OK) else None
    root, best = "/usr/lib/postgresql", None
    for v in sorted(os.listdir(root) if os.path.isdir(root) else [], key=lambda n: int(n) if n.isdigit() else -1):
        b = os.path.join(root, v, "bin")
        if all(os.access(os.path.join(b, x), os.X_OK) for x in ("initdb", "pg_ctl", "psql")):
            best = b
    return best


@unittest.skipUnless(os.environ.get("MONEY_CHECK_CORE_MIGRATIONS") and pg_bin(),
                     "set MONEY_CHECK_CORE_MIGRATIONS to the core repository's core-projector/src/main/resources/"
                     "db/migration (V001 to V005: the retention functions in microseconds) and have PostgreSQL server "
                     "binaries")
class PrunedMoneyHistoryOnPostgres(unittest.TestCase):
    """On a real server with the core's own migrations: conservation is computed from a seeded money history, age
    retention deletes most of it with the schema's own function, and conservation is computed again: the same funding,
    the same verdict. Control: the same read without the totals is a false conservation FAIL."""

    COUNTERS = staticmethod(lambda: {"m0": {"core_pending_commands": 0, "core_release_backlog": 0, "core_journal_seq": 7}})

    def setUp(self):
        import socket
        import subprocess
        self.subprocess, self.bin = subprocess, pg_bin()
        self.dir = tempfile.mkdtemp(prefix="mc-pg-", dir="/tmp")
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        self.port = sock.getsockname()[1]
        sock.close()
        data = os.path.join(self.dir, "data")
        self.sh([os.path.join(self.bin, "initdb"), "-D", data, "-U", "core", "-A", "trust", "--no-locale", "-E", "UTF8"])
        self.sh([os.path.join(self.bin, "pg_ctl"), "-D", data, "-w", "-l", os.path.join(self.dir, "log"), "-o",
                 f"-p {self.port} -c listen_addresses=127.0.0.1 -c unix_socket_directories=''", "start"])
        self.addCleanup(self.stop)
        self.psql_bin = os.path.join(self.bin, "psql")
        self.dsn = f"host=127.0.0.1 port={self.port} dbname=money user=core"
        self.sql("CREATE DATABASE money", db="postgres")
        migrations = os.environ["MONEY_CHECK_CORE_MIGRATIONS"]
        for name in sorted(n for n in os.listdir(migrations) if n.startswith("V") and n.endswith(".sql")):
            self.sh([self.psql_bin, self.dsn, "-X", "-q", "-1", "-v", "ON_ERROR_STOP=1", "-f", os.path.join(migrations, name)])
        # 1..5 are sixty days old (three deposits, a withdrawal, a settle), 6 and 7 an hour (a deposit, a withdrawal)
        old = "(extract(epoch FROM now() - interval '60 days') * 1000000)::bigint"
        new = "(extract(epoch FROM now() - interval '1 hour') * 1000000)::bigint"
        self.sql(f"""
INSERT INTO money_journal (journal_seq, log_position, movement_type, cluster_time_us, user_id, asset_id, amount, balance_after,
  request_id_high, request_id_low) VALUES
  (1, 100, 2, {old}, 1, 0, {700 * M}, {700 * M}, 0, 1), (2, 200, 2, {old}, 2, 1, {10 * M}, {10 * M}, 0, 2),
  (3, 300, 2, {old}, 1, 0, {400 * M}, {1100 * M}, 0, 3), (4, 400, 3, {old}, 1, 0, {100 * M}, {1000 * M}, 0, 4),
  (6, 600, 2, {new}, 1, 0, {5 * M}, {1005 * M}, 0, 6), (7, 700, 3, {new}, 1, 0, {5 * M}, {1000 * M}, 0, 7);
INSERT INTO money_journal (journal_seq, log_position, movement_type, cluster_time_us, trade_id, market_id, price, quantity,
  buyer_user_id, seller_user_id, taker_is_buy) VALUES (5, 500, 4, {old}, 9, 1, {M}, {M}, 1, 2, true);
INSERT INTO money_journal_leg (journal_seq, leg_no, user_id, asset_id, asset_role, balance_after, delta) VALUES
  (1, 0, 1, 0, NULL, 1, NULL), (2, 0, 2, 1, NULL, 1, NULL), (3, 0, 1, 0, NULL, 1, NULL), (4, 0, 1, 0, NULL, 1, NULL),
  (5, 0, 1, NULL, 0, 1, NULL), (5, 1, 1, NULL, 1, 1, NULL), (5, 2, 2, NULL, 0, 1, NULL), (5, 3, 2, NULL, 1, 1, NULL),
  (6, 0, 1, 0, NULL, 1, NULL), (7, 0, 1, 0, NULL, 1, NULL);""")

    def stop(self):
        self.subprocess.run([os.path.join(self.bin, "pg_ctl"), "-D", os.path.join(self.dir, "data"), "-m", "immediate",
                             "stop"], capture_output=True)
        shutil.rmtree(self.dir, ignore_errors=True)

    def sh(self, argv):
        p = self.subprocess.run(argv, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr[-800:])
        return p.stdout

    def sql(self, statement, db=None):
        dsn = self.dsn if db is None else f"host=127.0.0.1 port={self.port} dbname={db} user=core"
        return self.sh([self.psql_bin, dsn, "-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-c", statement]).strip()

    def conservation(self, **kw):
        funding = core_expected.funding_from_history(self.dsn, self.psql_bin, **kw)
        result, code, _ = sweep(FakeCore([CLEAN]), funding=lambda: funding, counters_source=self.COUNTERS)
        return funding, code, [c for c in result["checks"] if c["name"] == "conservation"][0]

    def test_conservation_is_the_same_before_and_after_a_delete(self):
        before, code, check = self.conservation()
        self.assertEqual((code, check["status"]), (0, "PASS"), json.dumps(check))
        self.assertEqual(before, ({0: 1105 * M, 1: 10 * M}, {0: 105 * M}, 7, None))
        self.assertNotIn("note", check)
        cutoff = "(extract(epoch FROM now() - interval '1 day') * 1000000)::bigint"
        # in two batches, the check run between them and after them
        self.assertEqual(self.sql(f"SELECT journal_deleted || '/' || legs_deleted FROM money_history_prune_v2({cutoff}, 2)"), "2/2")
        middle, code, check = self.conservation()
        self.assertEqual((code, check["status"], middle[:3]), (0, "PASS", before[:3]), json.dumps(check))
        self.assertEqual(self.sql(f"SELECT journal_deleted || '/' || legs_deleted FROM money_history_prune_v2({cutoff}, 100)"), "3/6")
        self.assertEqual(self.sql("SELECT string_agg(journal_seq::text, ',' ORDER BY journal_seq) FROM money_journal"), "6,7")
        after, code, check = self.conservation()
        self.assertEqual((code, check["status"]), (0, "PASS"), json.dumps(check))
        self.assertEqual(after[:3], before[:3])              # deposits, withdrawals and head: the same numbers
        self.assertEqual(after[3], {"through_seq": 5, "movements": 4, "totals_unknown_through": 0})
        self.assertEqual(check["note"], "4 deposits and withdrawals at or below journal seq 5 come from the pruned totals "
                                        "(age retention deleted their rows)")
        # control: without the totals the healthy ledger reads as a conservation breach of exactly the deleted funding
        ignored, code, check = self.conservation(pruned_totals=False)
        self.assertEqual((code, check["status"]), (2, "FAIL"))
        self.assertEqual(sorted((d["assetId"], d["gap"]) for d in check["drifts"]), [(0, 1000 * M), (1, 10 * M)])
        print("\nmoney history cut by retention: conservation PASS before and after, the same funding;",
              "control without the totals: FAIL, gaps", sorted((d["assetId"], d["gap"]) for d in check["drifts"]))

    def test_the_history_up_to_a_position(self):
        def through(low, high):
            moved = set()
            return core_expected.funding_from_history(self.dsn, self.psql_bin, window=(low, high), moved=moved)[:3], moved
        self.assertEqual(through(4, 5), (({0: 1100 * M, 1: 10 * M}, {0: 100 * M}, 7), set()))
        self.assertEqual(through(5, 6), (({0: 1105 * M, 1: 10 * M}, {0: 100 * M}, 7), {0}))
        self.assertEqual(through(7, 7), (({0: 1105 * M, 1: 10 * M}, {0: 105 * M}, 7), set()))
        cutoff = "(extract(epoch FROM now() - interval '1 day') * 1000000)::bigint"
        self.sql(f"SELECT * FROM money_history_prune_v2({cutoff}, 100)")
        self.assertEqual(through(5, 6), (({0: 1105 * M, 1: 10 * M}, {0: 100 * M}, 7), {0}))

    def test_totals_with_a_reset_mark_are_not_judged(self):
        cutoff = "(extract(epoch FROM now() - interval '1 day') * 1000000)::bigint"
        self.sql(f"SELECT * FROM money_history_prune_v2({cutoff}, 100)")
        self.assertEqual(self.conservation()[1], 0)
        self.sql("UPDATE money_journal_pruned SET through_seq = 0")           # by hand: totals left, the mark gone
        funding, code, check = self.conservation()
        self.assertEqual((code, check["status"]), (4, "INDETERMINATE"))
        self.assertIn("while the retention mark is 0", check["reason"])
        self.sql("UPDATE money_journal_pruned SET through_seq = 4")           # a mark that is not right below the rows
        _, code, check = self.conservation()
        self.assertEqual((code, check["status"]), (4, "INDETERMINATE"))
        self.assertIn("the first stored journal seq is 6, not 5", check["reason"])

    def test_a_history_another_delete_cut_is_not_judged(self):
        # rows deleted by a delete that knows no totals, then adopted by the owner: the sums below the mark are unknown
        self.sql("DELETE FROM money_journal_leg WHERE journal_seq <= 2; DELETE FROM money_journal WHERE journal_seq <= 2")
        _, code, check = self.conservation()
        self.assertEqual((code, check["status"]), (2, "FAIL"))      # before the adoption nothing says rows are gone
        cutoff = "(extract(epoch FROM now() - interval '1 day') * 1000000)::bigint"
        self.assertEqual(self.sql(f"SELECT adopted_through FROM money_history_adopt_v2({cutoff})"), "2")
        funding, code, check = self.conservation()
        self.assertEqual((code, check["status"]), (4, "INDETERMINATE"))
        self.assertEqual(funding[3]["totals_unknown_through"], 2)
        self.assertIn("at or below journal seq 2 and no totals of them", check["reason"])

    def test_a_history_begun_above_lost_movements(self):
        # 1..5 are lost with the database, and the core repository's schema records where the history begins
        if self.sql("SELECT to_regclass('money_history_start') IS NULL") == "t":
            self.skipTest("these migrations know no start of the history")
        self.sql(f"""
TRUNCATE money_journal, money_journal_leg;
INSERT INTO money_catalog (genesis_id, asset_count) VALUES (71, 2);
UPDATE money_journal_pruned SET through_seq = 5, totals_unknown_through = 5, max_before_us = 1;
INSERT INTO money_history_start (genesis_id, first_seq, first_time_us, reason) VALUES (71, 6, 1700000000000001, 'lost');
INSERT INTO money_journal (journal_seq, log_position, movement_type, cluster_time_us, user_id, asset_id, amount, balance_after,
  request_id_high, request_id_low) VALUES (6, 600, 2, 1700000000000001, 1, 0, {5 * M}, {1005 * M}, 0, 6),
  (7, 700, 3, 1700000060000001, 1, 0, {5 * M}, {1000 * M}, 0, 7);""")
        judged = lambda: sweep(FakeCore([CLEAN]), funding=lambda: core_expected.funding_from_history(self.dsn, self.psql_bin),
                               counters_source=HistoryThatBeginsLater.counters)
        result, code, _ = judged()
        self.assertEqual(code, 4, json.dumps(result["checks"][0]))
        self.assertIn("begins at journal seq 6", result["checks"][0]["reason"])
        self.sql(f"""INSERT INTO money_history_start_totals VALUES (0, {1000 * M}), (1, {10 * M});
UPDATE money_history_start SET totals_seq = 7, totals_time_us = 1700000060000001, totals_reason = 'accepted', totals_set_at = now()""")
        result, code, _ = judged()
        self.assertEqual(code, 0, json.dumps(result["checks"][0]))
        self.assertIn(f"cannot be proven before {HistoryThatBeginsLater.SINCE}", result["checks"][0]["note"])
        # up to a position, as while trading runs: the withdrawal at 7 is not in it, the start is
        moved = set()
        part = core_expected.funding_from_history(self.dsn, self.psql_bin, window=(6, 6), moved=moved)
        self.assertEqual((part[0], part[1], part[2], moved), ({0: 5 * M}, {}, 7, set()))
        self.assertEqual(core_expected.history_start(part)["amounts"], {0: 1000 * M, 1: 10 * M})
        core_expected.funding_from_history(self.dsn, self.psql_bin, window=(6, 7), moved=moved)
        self.assertEqual(moved, {0})
        self.sql("UPDATE money_history_start_totals SET amount = amount + 1 WHERE asset_id = 1")
        result, code, _ = judged()
        self.assertEqual((code, [d["gap"] for d in result["checks"][0]["drifts"]]), (2, [-1]))


if __name__ == "__main__":
    unittest.main()
