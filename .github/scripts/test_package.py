#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tests of package.py manifest: contract 2 is written from what the programs state about themselves, interfaces.json
must be what they read, and anything unknown or out of order is refused.

The positive cases run the real programs: money-check.pyz built from this tree (build_pyz.sh) and the market-sim binary
named by MARKET_SIM_BIN (CI builds it). Without MARKET_SIM_BIN those cases skip, except in CI, where they fail.

    MARKET_SIM_BIN=market-sim/market-sim python3 -m unittest discover -s .github/scripts -p 'test_package.py'
"""
import atexit
import copy
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
PACKAGE = os.path.join(HERE, "package.py")
sys.path.insert(0, os.path.join(ROOT, "money-check"))
import core_expected  # noqa: E402

SHA = "0123456789abcdef0123456789abcdef01234567"
_pyz = None


def pyz():
    """money-check.pyz built once from this tree."""
    global _pyz
    if _pyz is None:
        d = tempfile.mkdtemp(prefix="test-package-pyz-")
        atexit.register(shutil.rmtree, d)
        _pyz = os.path.join(d, "money-check.pyz")
        subprocess.run([os.path.join(ROOT, "money-check", "build_pyz.sh"), _pyz], check=True, capture_output=True)
    return _pyz


def sim_describe():
    """`market-sim -describe` of the real binary (MARKET_SIM_BIN)."""
    out = subprocess.run([os.environ["MARKET_SIM_BIN"], "-describe"], check=True, capture_output=True, text=True).stdout
    return json.loads(out)


def need_simulator(case):
    if not os.environ.get("MARKET_SIM_BIN"):
        if os.environ.get("GITHUB_ACTIONS"):
            case.fail("MARKET_SIM_BIN is not set: CI builds market-sim for these cases")
        case.skipTest("MARKET_SIM_BIN not set")


FAKE_SIM_DESCRIBE = {"provides": {"market-sim-catalog": 1}, "requires": {"gateway-api": [2, 2]},
                     "settings": ["GATEWAY_URL", "SIM_SOURCE"]}


class Manifest(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="test-package-")
        self.addCleanup(shutil.rmtree, self.tmp)
        self.pkg = os.path.join(self.tmp, "pkg")
        self.interfaces = os.path.join(ROOT, "interfaces.json")

    def run_package(self, *args):
        return subprocess.run([sys.executable, "-I", PACKAGE, *args], capture_output=True, text=True)

    def stage(self, sim_bytes, describe, report_sha=None):
        """A package of market-sim (amd64, the given bytes) and the real money-check.pyz (all), with market-sim's
        describe report bound to the staged file's sha256 (or report_sha)."""
        dist = os.path.join(self.tmp, "dist")
        dist_all = os.path.join(self.tmp, "dist-all")
        os.makedirs(dist)
        os.makedirs(dist_all)
        with open(os.path.join(dist, "market-sim"), "wb") as f:
            f.write(sim_bytes)
        shutil.copyfile(pyz(), os.path.join(dist_all, "money-check.pyz"))
        for d, files, arch in ((dist, "market-sim", "amd64"), (dist_all, "money-check.pyz", "all")):
            r = self.run_package("stage", "--dist", d, "--out", self.pkg, "--files", files, "--goarch", arch)
            self.assertEqual(r.returncode, 0, r.stderr)
        if describe is not None:
            sha = report_sha or hashlib.sha256(sim_bytes).hexdigest()
            with open(os.path.join(self.pkg, "entries", "market-sim-amd64.describe"), "w") as f:
                json.dump({"sha256": sha, "describe": describe}, f)

    def manifest(self, interfaces=None):
        r = self.run_package("manifest", "--pkg", self.pkg, "--arch", "amd64", "--arch", "all", "--repo", "tools",
                             "--sha", SHA, "--short-sha", SHA[:7], "--ref", "refs/heads/main", "--channel", "edge",
                             "--built-at", "2026-12-21T00:00:00Z", "--run-id", "1",
                             "--interfaces", interfaces or self.interfaces)
        if r.returncode != 0:
            return None, r.stderr
        with open(os.path.join(self.pkg, "files", "manifest.json")) as f:
            return json.load(f), r.stderr

    def interfaces_file(self, doc):
        path = os.path.join(self.tmp, "interfaces.json")
        with open(path, "w") as f:
            f.write(doc if isinstance(doc, str) else json.dumps(doc))
        return path

    def refused(self, needle, interfaces=None):
        m, err = self.manifest(interfaces)
        self.assertIsNone(m, "the manifest was written")
        self.assertIn(needle, err)
        self.assertFalse(os.path.exists(os.path.join(self.pkg, "files", "manifest.json")))

    # ---- the real programs

    def test_provides_equal_the_code_constants(self):
        need_simulator(self)
        with open(os.environ["MARKET_SIM_BIN"], "rb") as f:
            self.stage(f.read(), sim_describe())
        m, err = self.manifest()
        self.assertIsNotNone(m, err)
        self.assertEqual(list(m)[:12], ["contract", "repo", "sha", "shortSha", "ref", "tag", "channel", "version",
                                        "builtAt", "runId", "provides", "requires"])
        self.assertEqual(m["contract"], 2)
        self.assertEqual(m["provides"], {**core_expected.PROVIDES, **sim_describe()["provides"]})
        self.assertEqual(m["provides"], {"market-catalog": 1, "market-sim-catalog": 1})
        self.assertEqual(m["moneySchemaSha256"], core_expected.MONEY_SCHEMA["sha256"])
        for gone in ("features", "moneySchemaVersion", "moneySchemaRef"):
            self.assertNotIn(gone, m)

    def test_interfaces_json_is_what_the_code_reads(self):
        need_simulator(self)
        with open(self.interfaces) as f:
            declared = json.load(f)["requires"]
        read = {k: list(v) for k, v in core_expected.REQUIRES.items()}
        read.update(sim_describe()["requires"])
        self.assertEqual(declared, read)
        with open(os.environ["MARKET_SIM_BIN"], "rb") as f:
            self.stage(f.read(), sim_describe())
        m, err = self.manifest()
        self.assertIsNotNone(m, err)
        self.assertEqual(m["requires"], dict(sorted(read.items())))

    def test_settings_are_what_the_programs_accept(self):
        need_simulator(self)
        with open(os.environ["MARKET_SIM_BIN"], "rb") as f:
            self.stage(f.read(), sim_describe())
        m, err = self.manifest()
        self.assertIsNotNone(m, err)
        self.assertEqual(m["settings"], sorted(set(core_expected.SETTINGS) | set(sim_describe()["settings"])))
        self.assertIn("GATEWAY_URL", m["settings"])
        self.assertIn("MONEY_CHECK_STABLE_RETRIES", m["settings"])

    # ---- refusals (a stand-in market-sim file; the real money-check.pyz)

    def test_negative_control_the_stand_in_package_is_written(self):
        self.stage(b"market-sim stand-in\n", FAKE_SIM_DESCRIBE)
        m, err = self.manifest()
        self.assertIsNotNone(m, err)
        self.assertEqual(m["settings"], ["GATEWAY_URL", "MONEY_CHECK_STABLE_RETRIES", "MONEY_CHECK_STABLE_WAIT_MS",
                                         "SIM_SOURCE"])

    def test_an_unknown_interface_name_is_refused(self):
        self.stage(b"market-sim stand-in\n", FAKE_SIM_DESCRIBE)
        with open(self.interfaces) as f:
            doc = json.load(f)
        doc["requires"]["money-wires"] = [12, 12]
        self.refused("requires an unknown interface 'money-wires'", self.interfaces_file(doc))

    def test_an_unknown_interface_a_program_provides_is_refused(self):
        describe = copy.deepcopy(FAKE_SIM_DESCRIBE)
        describe["provides"]["market-sim-catalog-v1"] = 1
        self.stage(b"market-sim stand-in\n", describe)
        self.refused("provides an unknown interface 'market-sim-catalog-v1'")

    def test_min_above_max_is_refused(self):
        self.stage(b"market-sim stand-in\n", FAKE_SIM_DESCRIBE)
        with open(self.interfaces) as f:
            doc = json.load(f)
        doc["requires"]["gateway-api"] = [3, 2]
        self.refused("requires gateway-api [3, 2]: min is above max", self.interfaces_file(doc))

    def test_a_range_that_is_not_two_positive_integers_is_refused(self):
        self.stage(b"market-sim stand-in\n", FAKE_SIM_DESCRIBE)
        with open(self.interfaces) as f:
            base = json.load(f)
        for span, needle in (([2], "must be [min, max]"), (2, "must be [min, max]"), ([0, 2], "min must be a positive"),
                             ([2, "2"], "max must be a positive"), ([True, 2], "min must be a positive")):
            with self.subTest(span=span):
                doc = copy.deepcopy(base)
                doc["requires"]["gateway-api"] = span
                self.refused(needle, self.interfaces_file(doc))

    def test_interfaces_json_other_than_requires_is_refused(self):
        self.stage(b"market-sim stand-in\n", FAKE_SIM_DESCRIBE)
        with open(self.interfaces) as f:
            doc = json.load(f)
        self.refused("exactly one key, requires", self.interfaces_file(dict(doc, provides={})))
        self.refused("a key is given twice", self.interfaces_file(
            '{"requires": {"gateway-api": [2, 2], "gateway-api": [1, 2]}}'))

    def test_interfaces_json_that_is_not_what_the_programs_read_is_refused(self):
        self.stage(b"market-sim stand-in\n", FAKE_SIM_DESCRIBE)
        with open(self.interfaces) as f:
            base = json.load(f)
        wider = copy.deepcopy(base)
        wider["requires"]["gateway-api"] = [1, 2]
        missing = copy.deepcopy(base)
        del missing["requires"]["bridge-cli"]
        extra = copy.deepcopy(base)
        extra["requires"]["cluster-auth"] = [2, 2]
        for doc in (wider, missing, extra):
            with self.subTest(doc=doc):
                self.refused("the programs read", self.interfaces_file(doc))

    def test_a_describe_report_of_another_file_is_refused(self):
        self.stage(b"market-sim stand-in\n", FAKE_SIM_DESCRIBE, report_sha="f" * 64)
        self.refused("not the staged market-sim-linux-amd64")

    def test_a_missing_describe_report_is_refused(self):
        self.stage(b"market-sim stand-in\n", None)
        self.refused("market-sim-linux-amd64 has not described itself")

    def test_a_money_schema_sha_without_money_wire_is_refused(self):
        describe = dict(FAKE_SIM_DESCRIBE, moneySchemaSha256="a" * 64)
        self.stage(b"market-sim stand-in\n", describe)
        self.refused("moneySchemaSha256 goes with money-wire and only with it")

    def test_a_setting_that_is_not_an_environment_key_is_refused(self):
        describe = dict(FAKE_SIM_DESCRIBE, settings=["GATEWAY_URL", "-gateway-url"])
        self.stage(b"market-sim stand-in\n", describe)
        self.refused("settings must be distinct environment keys")

    def test_two_programs_providing_one_interface_are_refused(self):
        describe = copy.deepcopy(FAKE_SIM_DESCRIBE)
        describe["provides"]["market-catalog"] = 1
        self.stage(b"market-sim stand-in\n", describe)
        self.refused("market-catalog is provided by two programs")


if __name__ == "__main__":
    unittest.main()
