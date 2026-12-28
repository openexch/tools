#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""money_check.py -- the read-only money invariant checker of the Open Exchange core.

Both sides come from the core (core_expected.py): the ledger from core-bridge.jar's dump and the expected holds from the
core's own order snapshot (core-bridge.jar's order-dump), the jar re-hashed against --core-bridge-sha256; funding (deposits and
withdrawals) from the money history (--money-history-dsn) or a funding file written from it (--funding-file). It never
writes to the core or the money history.

There is one ledger source, the core, and no flag that chooses one. Exactly one funding source must be named; a
command line without one is refused.

Exit codes:  0 = every check judged and passed   2 = an invariant was violated
             1 = operational error (core unreachable, a missing setting, CoreDump timeout: CoreDump's own exit 3 is
                 mapped here, never to 3)
             3 = UNSTABLE: the core's content kept moving through every stable-read attempt and could not be judged by
                 position either (a funding file, or a difference no three attempts in a row showed)
             4 = INDETERMINATE: nothing violated, and at least one check could not be judged, so the sweep is not green
             64 = a usage error (a missing or unknown flag or value): the line names it.
"""

import argparse
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import core_expected  # noqa: E402


def build_arg_parser():
    p = _Parser(description="Read-only money invariant checker of the Open Exchange core.", allow_abbrev=False)
    p.add_argument("--core-bridge-jar", default=None, metavar="PATH",
                  help="the core's core-bridge.jar: both reads (dump, order-dump) run from it (required)")
    p.add_argument("--core-bridge-sha256", default=None, metavar="HEX",
                  help="the sha256 the jar must hash to, 64 lowercase hex (required)")
    p.add_argument("--core-timeout", type=int, default=40,
                  help="seconds to wait for each core read (CoreDump's own deadline is 30s)")
    p.add_argument("--core-addresses", default=None, help="the members' hosts, comma list in member order")
    p.add_argument("--core-port-base", type=int, default=None, help="the cluster port base")
    p.add_argument("--core-port-stride", type=int, default=100, help="the port stride per member (default 100)")
    p.add_argument("--local-host", default=None, help="this machine's address the core replies to")
    p.add_argument("--driver-mode", choices=["embedded", "external"], default=None,
                  help="the media driver of the two reads (required): embedded or external (with --aeron-dir)")
    p.add_argument("--aeron-dir", default=None, help="the external aeronmd's directory (external mode only)")
    p.add_argument("--tool-key-file", default=None, help="TOOL credential file for CoreDump (mode 600)")
    p.add_argument("--admin-key-file", default=None, help="ADMIN credential file for the order snapshot (mode 600)")
    p.add_argument("--money-history-dsn", default=None,
                  help="PostgreSQL connection string of the money history database (the funding source)")
    p.add_argument("--funding-file", default=None,
                  help="per-asset deposits and withdrawals written from the money history, instead of the DSN")
    p.add_argument("--psql", default="psql", help="the psql program (default psql)")
    p.add_argument("--java", default="java", help="the java program the two reads run with (default java)")
    p.add_argument("--jvm-opt", action="append", default=None,
                  help="a JVM option of the two reads, repeatable; replaces the default --add-opens set")
    p.add_argument("--core-metrics", default=None,
                  help="comma list of member /metrics URLs (required): checks core_pending_commands and "
                       "core_release_backlog, and reads the money journal head conservation is judged at")
    p.add_argument("--zero-hold-users", default=None,
                  help="users that must hold nothing at all, e.g. 900000-900999 (the simulator's own)")
    p.add_argument("--stable-retries", type=int, default=setting("MONEY_CHECK_STABLE_RETRIES"),
                  help="stable-read attempts before UNSTABLE (default 5, MONEY_CHECK_STABLE_RETRIES)")
    p.add_argument("--stable-wait-ms", type=int, default=setting("MONEY_CHECK_STABLE_WAIT_MS"),
                  help="wait between attempts (default 1000, MONEY_CHECK_STABLE_WAIT_MS)")
    p.add_argument("--json", action="store_true", help="emit one JSON object")
    p.add_argument("--describe", action="store_true",
                  help="print what this build serves and reads and the environment keys it accepts (one JSON object) "
                       "and exit")
    return p


def setting(key):
    """The integer value of an environment key of core_expected.SETTINGS, its default when unset: the one reader of the
    environment, so SETTINGS is every key money_check accepts."""
    return int(os.environ.get(key, core_expected.SETTINGS[key]))


def describe():
    """What the package manifest is written from: the interfaces this build serves (provides) and reads (requires, an
    inclusive [min, max] range each), the sha256 of the money schema its names are taken from, and its settings."""
    return {"provides": dict(core_expected.PROVIDES),
            "requires": {k: list(v) for k, v in core_expected.REQUIRES.items()},
            "moneySchemaSha256": core_expected.MONEY_SCHEMA["sha256"],
            "settings": sorted(core_expected.SETTINGS)}


def core_env(args, tool_key, admin_key):
    """The environment of the two reads: the core's address in each program's own names, the driver mode, the key."""
    stride = args.core_port_stride
    if args.core_port_base is None:
        raise core_expected.OperationalError("money_check needs --core-port-base")
    for flag, value in (("--core-addresses", args.core_addresses), ("--local-host", args.local_host),
                        ("--driver-mode", args.driver_mode)):
        if not value:
            raise core_expected.OperationalError(f"money_check needs {flag}")
    if (args.driver_mode == "external") != bool(args.aeron_dir):
        raise core_expected.OperationalError("--aeron-dir is required with --driver-mode external and refused with embedded")
    common = {"AERON_DIR": args.aeron_dir} if args.aeron_dir else {}
    dump = {"COREDUMP_DRIVER_MODE": args.driver_mode, "CORE_AUTH_CREDENTIAL": tool_key,
            "BRIDGE_CORE_CLUSTER_ADDRESSES": args.core_addresses, "BRIDGE_CORE_PORT_BASE": str(args.core_port_base),
            "BRIDGE_LOCAL_HOST": args.local_host,
            # CoreDump derives the ingress endpoints with the cluster-kit port math, whose stride defaults to 0: without
            # it the members' endpoints collapse onto one port on a box that runs several members
            "CLUSTER_PORT_STRIDE": str(stride)}
    # order-dump reads the same settings as dump (core-bridge.jar's BridgeConfig) with the ADMIN key
    probe = dict(dump, CORE_AUTH_CREDENTIAL=admin_key)
    return {"common": common, "dump": dump, "probe": probe}


def print_core(result):
    print(f"[{result['ts']}] core sweep: {result['status']}")
    print(f"   {result['statement']}")
    for a in result.get("attempts", []):
        if not a["stable"] and result.get("judged_by") != "position":
            print(f"   UNSTABLE attempt {a['attempt']}: {core_expected.UNSTABLE_TEXT}")
    if result.get("position"):
        print(f"   core position: consume={result['position']['consumePosition']} "
              f"lastAppliedTradeId={result['position']['lastAppliedTradeId']} "
              f"asOfLogPosition={result['position']['asOfLogPosition']}; {result.get('accounts')} accounts, "
              f"{result.get('live_orders')} live orders, {result.get('hold_entries')} holds")
    begins = result.get("history_start")
    if begins:
        at = begins["proven_from_us"]
        print(f"   the money history begins at journal seq {begins['first_seq']}: "
              + (f"nothing before {core_expected.utc_text(at)} is proven" if at else "it proves nothing yet"))
    for c in result.get("checks", []):
        line = f"   {c['status']:<13} {c['name']}"
        if c.get("reason"):
            line += f"  ({c['reason']})"
        if c.get("note"):
            line += f"  [{c['note']}]"
        print(line)
        for d in c.get("drifts", [])[:50]:
            print(f"        {json.dumps(d, sort_keys=True)}")
    for d in result.get("residual_holds", []):
        print(f"   {core_expected.residual_text(d)}")


def core_main(args):
    """One sweep with the core's own expected side. Exit 0 green, 2 violated, 3 unstable, 4 indeterminate (a check was
    not judged), 1 operational. The jar is copied into a private directory (0700) and the copy is what runs; the
    directory goes when the sweep ends."""
    with tempfile.TemporaryDirectory(prefix="money-check-") as private:
        return _core_main(args, private)


def _core_main(args, private):
    try:
        urls = [u.strip() for u in (args.core_metrics or "").split(",") if u.strip()]
        if not urls:
            raise core_expected.OperationalError("money_check needs --core-metrics: without the members' /metrics the "
                                                 "core counters and the money journal head are not read")
        tool_key = core_expected.read_key(args.tool_key_file, "--tool-key-file")
        admin_key = core_expected.read_key(args.admin_key_file, "--admin-key-file")
        java = [args.java, *(core_expected.JVM_FLAGS if args.jvm_opt is None else args.jvm_opt)]
        dump_argv, probe_argv = core_expected.bridge_programs(args.core_bridge_jar, args.core_bridge_sha256, private, java)
        env = core_env(args, tool_key, admin_key)
        if len(set(urls)) != len(urls) or len(urls) != len(args.core_addresses.split(",")):
            raise core_expected.OperationalError("money_check needs one distinct metrics URL per core member")
        if bool(args.money_history_dsn) == bool(args.funding_file):
            raise core_expected.OperationalError("money_check needs exactly one funding source: --money-history-dsn or "
                                                 "--funding-file")
        if args.money_history_dsn:
            funding = lambda: core_expected.funding_from_history(args.money_history_dsn, args.psql)
            through = lambda window, moved: core_expected.funding_from_history(args.money_history_dsn, args.psql,
                                                                               window=window, moved=moved)
        else:
            through = None      # a file is the history of one instant: it cannot be read up to another position
            funding = lambda: core_expected.funding_from_file(args.funding_file)
        counters = lambda: core_expected.core_counters(urls)
        zero = [tuple(r) for r in ranges_of(args.zero_hold_users)] if args.zero_hold_users else ()
        reader = core_expected.CoreReader(dump_argv, probe_argv, env, args.core_timeout)
        result, code = core_expected.sweep(reader, funding, zero, counters, args.stable_retries, args.stable_wait_ms,
                                           log=lambda m: print(m, file=sys.stderr), funding_through=through)
    except core_expected.OperationalError as e:
        print(f"money_check: operational error: {e}", file=sys.stderr)
        if args.json:
            print(json.dumps({"mode": "core", "status": "ERROR", "error": str(e), "statement": core_expected.STATEMENT}))
        return 1
    if args.json:
        print(json.dumps(result), flush=True)
    else:
        print_core(result)
    return code


def ranges_of(spec):
    out = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        lo, _, hi = part.partition("-")
        out.append((int(lo), int(hi or lo)))
    return out


class _Parser(argparse.ArgumentParser):
    """A usage error exits 64 (EX_USAGE), never 2: 2 means an invariant was violated."""

    def error(self, message):
        self.print_usage(sys.stderr)
        print(f"money_check: usage: {message}", file=sys.stderr)
        sys.exit(64)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    try:
        args = build_arg_parser().parse_args(argv)
    except SystemExit as e:
        return e.code
    if args.describe:
        print(json.dumps(describe(), sort_keys=True))
        return 0
    return core_main(args)


if __name__ == "__main__":
    sys.exit(main())
