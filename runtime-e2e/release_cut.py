#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Release cut checker: every artifact of a cut is bound to a single source SHA. A harness tool, not the release gate itself.

usage: release_cut.py check <manifest> [--cut <cut manifest>] [--class product|rig|nightly]
       release_cut.py check <arm64 sibling manifest> --cut <cut manifest>                               (rule K11)
       release_cut.py record-builds <out.json> <name>=<repo>:<source_sha>:<path>[,<path>...] ...
       release_cut.py audit <state root | listing.json> --manifest <m> [--cut <cut>] [--swap SLOT=A,B]
       release_cut.py precheck <state root>... [--pg-rows <rows.json>] [--aeron-dir <dir>]                (runbook step 1)
       release_cut.py activation-record <run dir> [--audit <audit.json>]
       release_cut.py genesis-ids <state root> --schema <money-schema.xml | AE jar>

``check`` takes either the cut manifest itself (schema ``rc2-cut/2``, or the older ``rc2-cut/1`` that names the core
``assets``) or a fixture manifest derived from it (schema_version 2,
``manifest_kind`` s17-*, checked against ``--cut``). It prints one line per refusal, ``K<n> <text>``, and exits 1 when any rule
refuses, 0 when none does. The rules:
  K1  an artifact without sha256, without a 40-hex source_sha, with tree_dirty true, or whose file re-hash differs
  K2  an embedded schema identity that differs from ``schemas`` (Java: the sha256 of the schema XML resources in the jar; C++: the
      schema sha256 strings compiled into the binary, the identity its start line prints, ct/app/bridge/main.cpp:143-144)
  K3  a test or negative build (ct_*_nc_*, ct_*_tc_*, *_b) in a product kind
  K4  a source_sha that is not its repo's single entry, or that is not DERIVED as its derivation says (rebuild-equal: two builds
      of that source in the build record are byte-equal and equal the artifact; binary-build-info: the build record holds the
      artifact and the binary carries the source sha (or, for the Aeron driver files, the substrate Aeron version); attested is
      refused in a product kind). Every staged byte is the cut's: there is no exemption for an older build (the
      cross-version and upgrade kinds are retired with the clean genesis; they come back as a designed upgrade suite)
  K5  a retired artifact (core-bridge or assets-bridge, oms-app, match-gateway) in a core-topology manifest, as a product
      artifact, a staged file or a process; the cut's ``tools`` block is the one place the core-bridge jar may appear, as
      the CoreDump command-line tool (``money-check``), which no fixture slot or nightly entry ever runs
  K6  a genesis block that does not state the genesis record (GENESIS_RECORD: ME configVersion 1, behaviour 2, maxWireVersion 15;
      core configVersions [1], behaviour 5, maxWireVersion 15) explicitly, with these values and types, two genesisId values,
      or a constant genesisId in a product kind; at cut time also a record that is not the behaviour and the wire the
      pinned match and core commits state in their interfaces.json
  K7  a driver profile value other than external or embedded, or a prod profile with an embedded process
  K8  a substrate block whose Aeron versions differ; at cut time also a member jar (core, match) that does not carry exactly
      the consensus module classes of cluster-consensus MEMBER_CONSENSUS, by the sha256 its pinned commit lists: the
      official Aeron and the copy the members run say the same version
  K9  an unknown key, a missing required key, a short sha (a per-member artifact key is unknown by design)
  K10 two engine jars built against different cluster-kit pins, or a pin other than the substrate's
  K11 (an arm64 sibling manifest, schema ``arm64-sibling/1``, checked against its cut) an artifact whose declared source sha,
      or the source sha the binary carries, is not the commit the cut names for its repo; a C++ artifact of the cut or a Go
      tool missing from the set; a Go tool whose two builds differ; a sibling that names another cut
  K12 (a cut manifest checked by itself, at cut time) the SBE schema id registry ``sbe-schema-ids.txt`` is not byte-identical
      in every pinned repo that carries it (core, match, cluster-tools, gateway, tools), or one of them has none at its
      pinned commit; the refusal names the repos of each distinct copy

``rules`` is the test seam: a RED manifest is refused with the rule's text, and passes with that rule switched off.

Environment (no machine defaults; a path that is needed and unset stops with a message naming its variable):
  CUT_TOOLS_REPO  the tools git work tree the probe sources are read from (default: the checkout this file lives in)
  CUT_CT_REPO     the cluster-tools git work tree the T1 driver sources are read from
  CUT_CORE_REPO, CUT_MATCH_REPO, CUT_GATEWAY_REPO
                  the core, match and gateway git work trees the schema id registry is read from (K12) and the engines' interfaces.json
                  (K6), cut manifests only
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import re
import sys
import zipfile

from contracts import Violation
from machine_paths import env_path

SCHEMA = 'rc2-cut/5'                      # what a new cut manifest declares
# The cut manifest layouts the checker reads. rc2-cut/5 adds the public market-data service (oe-marketdata, gateway repo), the
# genesis tool (ct-genesis, cluster-tools) and the market simulator (market-sim, tools, a pure-Go build); rc2-cut/4 adds the gateway's history projector (oe-projector) and requires
# ``substrate.aeron_patches`` (the cluster-tools lock's Aeron patch files); rc2-cut/3 adds the gateway repo and its two
# binaries (oe-gateway, oe-stream) to rc2-cut/2; rc2-cut/2 names the core repo ``core`` and its jars ``core-*``;
# rc2-cut/1 (cuts written before the rename) names them ``assets`` / ``assets-*``. Every older layout stays readable as
# written.
LAYOUTS = {
    'rc2-cut/1': {'repo': 'assets', 'cluster': 'assets-cluster.jar', 'projector': 'assets-projector.jar',
                  'retired': {'assets-bridge', 'oms-app', 'match-gateway'}},
    'rc2-cut/2': {'repo': 'core', 'cluster': 'core-cluster.jar', 'projector': 'core-projector.jar',
                  'retired': {'core-bridge', 'oms-app', 'match-gateway'}},
    'rc2-cut/3': {'repo': 'core', 'cluster': 'core-cluster.jar', 'projector': 'core-projector.jar',
                  'retired': {'core-bridge', 'oms-app', 'match-gateway'}, 'gateway': True},
    'rc2-cut/4': {'repo': 'core', 'cluster': 'core-cluster.jar', 'projector': 'core-projector.jar',
                  'retired': {'core-bridge', 'oms-app', 'match-gateway'}, 'gateway': True, 'projector_binary': True,
                  'aeron_patches': True},
    'rc2-cut/5': {'repo': 'core', 'cluster': 'core-cluster.jar', 'projector': 'core-projector.jar',
                  'retired': {'core-bridge', 'oms-app', 'match-gateway'}, 'gateway': True, 'projector_binary': True,
                  'aeron_patches': True, 'marketdata': True, 'genesis_tool': True, 'simulator': True},
}
SCHEMAS = tuple(LAYOUTS)
RULES = tuple(f'K{n}' for n in range(1, 13))
CLASSES = ('product', 'rig', 'nightly')
RIG_CLASSES = ('rig', 'nightly')
OTHER_REPOS = ('match', 'cluster-kit', 'cluster-tools', 'tools')
SCHEMA_NAMES = ('money', 'order', 'me_journal')


MONEY_SCHEMA_MEMBER = 'sbe/money-schema.xml'
# Product artifacts of the cut: repo, language, derivations accepted in a product kind, embedded schema identities. The
# two core jars come from the layout (``product(schema)``); the rest are the same in every layout.
_PRODUCT_REST = {
    'match-cluster.jar': {'repo': 'match', 'lang': 'java', 'engine': True,
                          'schemas': {'order': 'sbe/order-schema.xml', 'me_journal': 'sbe/me-journal-schema.xml'}},
    'ct-forwarder': {'repo': 'cluster-tools', 'lang': 'cpp', 'stamped': True, 'schemas': ('money', 'order')},
    'ct-bridge': {'repo': 'cluster-tools', 'lang': 'cpp', 'stamped': True, 'schemas': ('money', 'me_journal')},
    'aeronmd': {'repo': 'cluster-tools', 'lang': 'cpp', 'schemas': ()},
    'libaeron_driver.so': {'repo': 'cluster-tools', 'lang': 'cpp', 'schemas': ()},
    'libaeron.so': {'repo': 'cluster-tools', 'lang': 'cpp', 'schemas': ()},
}
# The gateway repo's two binaries (rc2-cut/3): C++, stamped with the gateway commit (GW_BUILD_SOURCE_SHA, /health
# "build"), carrying the money schema sha256 the gateway lock pins
GATEWAY_PRODUCT = {
    'oe-gateway': {'repo': 'gateway', 'lang': 'cpp', 'stamped': True, 'schemas': ('money',)},
    'oe-stream': {'repo': 'gateway', 'lang': 'cpp', 'stamped': True, 'schemas': ('money',)},
}
# The gateway repo's history projector (rc2-cut/4): C++, stamped like the other two
GATEWAY_PROJECTOR = {'oe-projector': {'repo': 'gateway', 'lang': 'cpp', 'stamped': True, 'schemas': ('money',)}}
# rc2-cut/5: the public market-data service (C++, stamped with the gateway commit, carrying the money schema sha256 the
# gateway lock pins, as the other gateway binaries do), the genesis tool (C++, stamped with the cluster-tools commit; it
# compiles no schema identity in) and the market simulator (Go: two byte-equal builds, the tools commit linked in)
MARKETDATA_PRODUCT = {'oe-marketdata': {'repo': 'gateway', 'lang': 'cpp', 'stamped': True, 'schemas': ('money',)}}
GENESIS_TOOL = {'ct-genesis': {'repo': 'cluster-tools', 'lang': 'cpp', 'stamped': True, 'schemas': ()}}
SIMULATOR = {'market-sim': {'repo': 'tools', 'lang': 'go', 'stamped': True, 'schemas': ()}}
GATEWAY_SHIM = 'runtime-e2e/gateway_shim.py'
PROJECTOR_STUB = 'runtime-e2e/projector_stub.py'
CORE_PROBE_SOURCE = Path(__file__).resolve().parent / 'java' / 'CoreProbe.java'
# Every retired artifact name of every layout: an old assets-bridge jar stays retired in a new cut, as core-bridge does.
RETIRED = set().union(*(layout['retired'] for layout in LAYOUTS.values()))
RETIRED_FILE = re.compile(r'(assets-bridge|core-bridge|oms-app|match-gateway)[^/]*$')
TEST_BUILD = re.compile(r'(^|/)(ct_[a-z0-9]+_(nc|tc)_[a-z0-9_]+|[^/]*_b)$')
DERIVATIONS = {'rebuild-equal', 'binary-build-info', 'attested'}
KIT_POM = 'META-INF/maven/com.openexchange/cluster-kit/pom.properties'
HARNESS = {'core_probe', 'journal_probe', 't1_me_driver', 't1_core_driver', 'probe_aeronmd', 'probe_libaeron_driver.so',
           'probe_libaeron.so'}
PROCESSES = {'me', 'ae', 'projector', 'forwarder', 'bridge'}
SUBSTRATE_AERON = {'ae', 'me', 'projector', 'cpp', 'host_aeronmd'}

TOP_KEYS = {'schema', 'class', 'cut_id', 'created', 'harness_commit', 'repos', 'schemas', 'substrate', 'artifacts', 'harness',
            'genesis', 'driver_profiles', 'retired', 'excluded', 'build_record'}
TOP_OPTIONAL = {'note', 'tools'}
# Tool-only artifacts of a cut: command-line programs an operator runs against the cut's core, never a service. ``main`` is the
# class the tool runs; ``file`` the jar name. A tools entry is checked as a product artifact is (K1, K2, K4) and is never
# staged: the fixture index (``_cut_index``) does not know it, so a slot or a process naming it is still refused (K5, K9).
TOOL_KEYS = {'path', 'sha256', 'source_sha', 'derivation', 'tree_dirty', 'kind', 'main'}
TOOLS = {'core-dump': {'file': 'core-bridge.jar', 'lang': 'java', 'main': 'com.openexchange.core.bridge.CoreDump',
                       'schemas': {'money': 'sbe/money-schema.xml'}}}
ARTIFACT_KEYS = {'path', 'sha256', 'source_sha', 'derivation', 'tree_dirty', 'kind'}
HARNESS_KEYS = {'path', 'sha256', 'kind', 'driver_mode', 'source_path', 'source_sha256'}
SUBSTRATE_KEYS = {'aeron', 'kit_pin', 'kit_jar', 'sbe', 'aeron_patches'}
# One Aeron patch file of the cluster-tools lock (``aeron_patches``): ``lock_path`` the path the lock names (relative to
# the cluster-tools tree), ``path`` the file the cut's driver build applied, ``sha256`` its digest
AERON_PATCH_KEYS = {'lock_path', 'path', 'sha256'}
CT_LOCK = 'dependencies.lock'
KIT_JAR_KEYS = {'path', 'sha256', 'source_sha', 'derivation', 'tree_dirty'}
GENESIS_KEYS = {'me', 'core', 'order'}
ME_GENESIS_KEYS = {'configVersion', 'behaviorVersion', 'commandLedgerCapacity', 'maxWireVersion', 'genesisId'}
CORE_GENESIS_KEYS = {'configVersions', 'behaviorVersion', 'maxWireVersion', 'genesisId'}
# The genesis record each cluster takes, every value explicit in the cut's genesis block (K6; a missing key is K9 too): the
# ME records EngineConfig 1 at behaviour 2 and wire ceiling 15 (order schema 15); the core ADOPTs one CoreConfig,
# configVersion 1 at behaviour 5 and wire ceiling 15 (money schema 15). A value of another type (true for 1) is refused.
GENESIS_RECORD = {'me': {'configVersion': 1, 'behaviorVersion': 2, 'maxWireVersion': 15},
                  'core': {'configVersions': [1], 'behaviorVersion': 5, 'maxWireVersion': 15}}
# Where the pinned engine commits state the same numbers: interfaces.json, the file their package manifests are written from.
ENGINE_INTERFACES = {'me': ('match', {'behaviorVersion': 'match-behaviour', 'maxWireVersion': 'order-wire'}),
                     'core': ('core', {'behaviorVersion': 'core-behaviour', 'maxWireVersion': 'money-wire'})}
INTERFACES_JSON = 'interfaces.json'
ME_JOURNAL_SOURCE = 'match-common/src/main/resources/sbe/me-journal-schema.xml'
PER_GENESIS = 'per-genesis'
PROFILE_NAMES = {'prod', 'dev'}
BUILD_RECORD_KEYS = {'path', 'sha256'}
HEX40 = re.compile(r'[0-9a-f]{40}')
HEX64 = re.compile(r'[0-9a-f]{64}')


def layout(schema):
    """The layout of a cut manifest schema; an unknown schema reads as the current one (K9 refuses it separately)."""
    return LAYOUTS.get(schema, LAYOUTS[SCHEMA])


def repos_of(schema):
    return (layout(schema)['repo'],) + OTHER_REPOS + (('gateway',) if layout(schema).get('gateway') else ())


def product(schema=SCHEMA):
    """The product artifacts of a cut written in ``schema``."""
    lay = layout(schema)
    core = {'repo': lay['repo'], 'lang': 'java', 'engine': True, 'schemas': {'money': MONEY_SCHEMA_MEMBER}}
    out = {'match-cluster.jar': _PRODUCT_REST['match-cluster.jar'], lay['cluster']: dict(core), lay['projector']: dict(core)}
    out.update((k, v) for k, v in _PRODUCT_REST.items() if k != 'match-cluster.jar')
    if lay.get('gateway'):
        out.update(GATEWAY_PRODUCT)
    if lay.get('projector_binary'):
        out.update(GATEWAY_PROJECTOR)
    if lay.get('marketdata'):
        out.update(MARKETDATA_PRODUCT)
    if lay.get('genesis_tool'):
        out.update(GENESIS_TOOL)
    if lay.get('simulator'):
        out.update(SIMULATOR)
    return out


def aeron_roles(schema=SCHEMA):
    lay = layout(schema)
    return {'match-cluster.jar': 'me', lay['cluster']: 'ae', lay['projector']: 'projector', 'libaeron_driver.so': 'cpp'}


def fixture_names(schema=SCHEMA):
    """Fixture artifact role -> the cut artifact name it stages."""
    lay = layout(schema)
    names = {'me': 'match-cluster.jar', 'ae': lay['cluster'], 'projector': lay['projector'], 'forwarder': 'ct-forwarder',
             'bridge': 'ct-bridge', 'forwarder_b': 'ct-forwarder', 'bridge_b': 'ct-bridge',
             'shadow': lay['cluster']}            # the replica is CORE_ROLE=replica of the core jar
    if lay.get('gateway'):
        names.update(gateway='oe-gateway', stream='oe-stream')
    if lay.get('projector_binary'):
        names.update(history_projector='oe-projector')
    if lay.get('marketdata'):
        names.update(marketdata='oe-marketdata')
    return names


def core_repo(cut):
    """The core repo's commit in a cut of either layout (``repos.core``, or ``repos.assets`` in an rc2-cut/1 cut)."""
    return ((cut or {}).get('repos') or {}).get(layout((cut or {}).get('schema'))['repo'])


PRODUCT = product()


class Findings:
    def __init__(self, rules):
        self.rules = set(rules)
        self.items = []
        self.waived = []          # Harness drift findings a rig manifest waived with a named reason

    def add(self, rule, text):
        if rule in self.rules and (rule, text) not in self.items:
            self.items.append((rule, text))

    def by_rule(self):
        return sorted({rule for rule, _ in self.items}, key=lambda r: int(r[1:]))


def sha256_file(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def _unknown(f, what, entry, allowed, required=None):
    if not isinstance(entry, dict):
        f.add('K9', f'{what}: must be an object')
        return False
    extra = sorted(set(entry) - set(allowed))
    if extra:
        f.add('K9', f'{what}: unknown key(s) ' + ', '.join(extra))
    missing = sorted(set(required if required is not None else allowed) - set(entry))
    if missing:
        f.add('K9', f'{what}: missing key(s) ' + ', '.join(missing))
    return True


def _same_value(got, want):
    """Equal value and type, element by element: ``True`` is not 1, ``1.0`` is not 1, ``(1,)`` is not ``[1]``."""
    if type(got) is not type(want):
        return False
    if isinstance(want, list):
        return len(got) == len(want) and all(_same_value(g, w) for g, w in zip(got, want))
    return got == want


def _shas(f, what, entry):
    for key, value in entry.items():
        if key == 'sha256' or key.endswith('_sha256'):
            if not (isinstance(value, str) and HEX64.fullmatch(value)):
                f.add('K9', f'{what}.{key}: not a 64-hex sha256 ({value!r})')
        elif key in ('source_sha',) or key.endswith('_commit'):
            if not (isinstance(value, str) and HEX40.fullmatch(value)):
                f.add('K9', f'{what}.{key}: not a 40-hex commit ({value!r})')


def _rehash(f, what, entry, need_source=True):
    """sha256 present, 40-hex source_sha, tree_dirty false, the file re-hash equal."""
    digest = entry.get('sha256')
    if not (isinstance(digest, str) and HEX64.fullmatch(digest)):
        f.add('K1', f'{what}: no sha256')
        return False
    if need_source and not (isinstance(entry.get('source_sha'), str) and HEX40.fullmatch(entry['source_sha'])):
        f.add('K1', f'{what}: no 40-hex source_sha')
    if 'tree_dirty' in entry and entry['tree_dirty'] is not False:
        f.add('K1', f'{what}: built from a dirty tree (tree_dirty {entry["tree_dirty"]!r})')
    path = Path(str(entry.get('path', '')))
    if not path.is_absolute() or path.is_symlink() or not path.is_file():
        f.add('K1', f'{what}: file missing or not a plain absolute path: {path}')
        return False
    if sha256_file(path) != digest:
        f.add('K1', f'{what}: file re-hash differs from the manifest sha256 ({path})')
        return False
    return True


def _jar_member(path, member):
    try:
        with zipfile.ZipFile(path) as jar:
            return jar.read(member)
    except (KeyError, zipfile.BadZipFile, OSError):
        return None


def kit_pin_of(path):
    data = _jar_member(path, KIT_POM)
    if data is None:
        return None
    for line in data.decode('utf-8', 'replace').splitlines():
        if line.startswith('version='):
            return line.split('=', 1)[1].strip()
    return None


def _schemas_k2(f, name, entry, schemas, spec):
    path = Path(str(entry.get('path', '')))
    if not path.is_file():
        return
    if spec['lang'] == 'java':
        for schema, member in spec['schemas'].items():
            data = _jar_member(path, member)
            if data is None:
                f.add('K2', f'{name}: carries no {member} (schema {schema} identity unreadable)')
            elif hashlib.sha256(data).hexdigest() != schemas.get(schema):
                f.add('K2', f'{name}: {member} sha256 {hashlib.sha256(data).hexdigest()} != schemas.{schema} {schemas.get(schema)}')
    else:
        blob = path.read_bytes()
        for schema in spec['schemas']:
            want = schemas.get(schema) or ''
            if not want or want.encode() not in blob:
                f.add('K2', f'{name}: the build identity does not carry schemas.{schema} {want}')


def _derived_k4(f, name, entry, spec, repos, record, aeron_version, cls):
    source = entry.get('source_sha')
    want = repos.get(spec['repo'])
    if source != want:
        f.add('K4', f'{name}: source_sha {source} is not the single {spec["repo"]} entry {want}')
    derivation = entry.get('derivation')
    if derivation not in DERIVATIONS:
        f.add('K9', f'{name}: derivation must be one of ' + ', '.join(sorted(DERIVATIONS)) + f', got {derivation!r}')
        return
    builds = [b for b in record.get(name, []) if b.get('source_sha') == source]
    shas = [b.get('sha256') for b in builds]
    if derivation == 'attested':
        if cls == 'product':
            f.add('K4', f'{name}: derivation attested (a builder-set label only) is refused in a product kind')
        return
    if derivation == 'rebuild-equal':
        if spec['lang'] == 'cpp':
            f.add('K4', f'{name}: rebuild-equal is the Java jars\' and the Go tools\' derivation; a C++ binary is binary-build-info')
        if len(shas) < 2 or len(set(shas)) != 1:
            f.add('K4', f'{name}: no two byte-equal builds of {source} in the build record (rebuild-equal not shown)')
        elif shas[0] != entry.get('sha256'):
            f.add('K4', f'{name}: the rebuild of {source} is {shas[0]}, the artifact is {entry.get("sha256")} (not derived)')
        else:
            # Two BUILDS, not one file listed twice: distinct real paths in distinct build roots, neither of
            # them the artifact itself
            art = os.path.realpath(str(entry.get('path', '')))
            paths = {os.path.realpath(str(b.get('path', ''))) for b in builds}
            roots = {os.path.dirname(p) for p in paths}
            if len(paths) < 2 or len(roots) < 2 or art in paths:
                f.add('K4', f'{name}: rebuild-equal needs two distinct builds (distinct paths in distinct build roots, neither the '
                            f'artifact): {sorted(paths)}')
        path = Path(str(entry.get('path', '')))
        if spec['lang'] == 'go' and path.is_file() and not (source and source.encode() in path.read_bytes()):
            f.add('K4', f'{name}: the binary does not carry its source sha {source} (main.sourceSha not linked)')
        return
    if spec['lang'] == 'java':
        f.add('K4', f'{name}: binary-build-info is the C++ derivation; a jar is derived by rebuild-equal')
        return
    if spec['lang'] == 'go':
        f.add('K4', f'{name}: binary-build-info is the C++ derivation; a Go tool is derived by rebuild-equal')
        return
    if entry.get('sha256') not in shas:
        f.add('K4', f'{name}: the build record holds no build of {source} with sha256 {entry.get("sha256")}')
    path = Path(str(entry.get('path', '')))
    if path.is_file():
        blob = path.read_bytes()
        token = (source if spec.get('stamped') else aeron_version) or ''
        if not token or token.encode() not in blob:
            what = 'source sha' if spec.get('stamped') else 'Aeron version'
            f.add('K4', f'{name}: the binary does not carry its {what} {token} (binary-build-info not shown)')


# The harness programs come from the cut's own commits (the probe sources of tools at harness_commit, the T1
# drivers of cluster-tools at repos.cluster-tools); a stale probe or a stale harness_commit is refused.
HARNESS_SOURCES = {'core_probe': ('tools', 'runtime-e2e/java/CoreProbe.java'),
                   'journal_probe': ('tools', 'runtime-e2e/java/JournalProbe.java'),
                   't1_me_driver': ('cluster-tools', 'app/forwarder/it/ItMeDriver.java'),
                   't1_core_driver': ('cluster-tools', 'app/forwarder/it/ItCoreDriver.java')}
REPO_PATHS = {'tools': Path(os.environ.get('CUT_TOOLS_REPO', str(Path(__file__).resolve().parent.parent))),
              'cluster-tools': env_path('CUT_CT_REPO', 'the cluster-tools git work tree the T1 driver sources are read from'),
              'core': env_path('CUT_CORE_REPO', 'the core git work tree the schema id registry is read from'),
              'match': env_path('CUT_MATCH_REPO', 'the match git work tree the schema id registry is read from'),
              'gateway': env_path('CUT_GATEWAY_REPO', 'the gateway git work tree the schema id registry is read from')}


def git_blob(repo, commit, rel):
    """The bytes of ``rel`` at ``commit`` of a repo of REPO_PATHS, or None (the test seam of the harness check)."""
    r = subprocess.run(['git', '-C', str(REPO_PATHS[repo]), 'show', f'{commit}:{rel}'], capture_output=True)
    return r.stdout if r.returncode == 0 else None


def _harness_at_commit(f, m, harness, repos):
    commit = m.get('harness_commit')
    if commit is not None and repos.get('tools') is not None and commit != repos.get('tools'):
        f.add('K4', f'harness_commit {commit} is not repos.tools {repos.get("tools")} (one tools commit per cut)')
    for name, (repo, rel) in HARNESS_SOURCES.items():
        entry = harness.get(name)
        if not isinstance(entry, dict) or not entry.get('source_sha256'):
            continue
        at = commit if repo == 'tools' else repos.get('cluster-tools')
        where = 'harness_commit' if repo == 'tools' else 'repos.cluster-tools'
        blob = git_blob(repo, at, rel) if at else None
        if blob is None:
            f.add('K4', f'harness.{name}: {rel} not found at {where} {at}')
        elif hashlib.sha256(blob).hexdigest() != entry['source_sha256']:
            f.add('K4', f'harness.{name}: source_sha256 {entry["source_sha256"][:12]} is not {rel} at {where} {at} '
                        f'({hashlib.sha256(blob).hexdigest()[:12]}): a stale probe')


# K12: every repo that carries the SBE schema id registry holds the same bytes at its pinned commit. Each repo's own test holds
# its schema files and id constants to its copy; only the cut sees all the copies at once. Keys are REPO_PATHS keys; the
# core repo is ``assets`` in an rc2-cut/1 cut.
SBE_SCHEMA_IDS = 'sbe-schema-ids.txt'
SBE_SCHEMA_ID_REPOS = ('core', 'match', 'cluster-tools', 'gateway', 'tools')


def _schema_ids_k12(f, m):
    """K12: the registry copies at the cut's pinned commits are byte-identical; a refusal names the repos of each copy."""
    if not isinstance(m, dict):
        return
    repos = m.get('repos') if isinstance(m.get('repos'), dict) else {}
    core_key = layout(m.get('schema'))['repo']
    copies, missing = {}, []
    for key in SBE_SCHEMA_ID_REPOS:
        name = core_key if key == 'core' else key
        if name not in repos_of(m.get('schema')):
            continue
        commit = repos.get(name)
        if not (isinstance(commit, str) and HEX40.fullmatch(commit)):
            continue                                  # K9 refuses the commit itself
        try:
            blob = git_blob(key, commit, SBE_SCHEMA_IDS)
        except Violation as e:
            f.add('K12', f'repos.{name}: {SBE_SCHEMA_IDS} not readable: {e}')
            continue
        if blob is None:
            missing.append(name)
        else:
            copies.setdefault(hashlib.sha256(blob).hexdigest(), []).append(name)
    if missing:
        f.add('K12', f'{SBE_SCHEMA_IDS} missing at the pinned commit of: ' + ', '.join(missing))
    if len(copies) > 1:
        groups = sorted(copies.items(), key=lambda kv: (-len(kv[1]), kv[1]))
        f.add('K12', f'{SBE_SCHEMA_IDS} is not byte-identical across the pinned repos: '
                     + '; '.join(f'{", ".join(names)} sha256 {digest[:12]}' for digest, names in groups))


def _engine_interfaces_k6(f, m):
    """K6: GENESIS_RECORD is what the pinned engine commits state, so a raised behaviour or schema cannot leave it stale."""
    repos = m.get('repos') if isinstance(m.get('repos'), dict) else {}
    for scope, (repo, names) in ENGINE_INTERFACES.items():
        name = layout(m.get('schema'))['repo'] if repo == 'core' else repo
        commit = repos.get(name)
        if not (isinstance(commit, str) and HEX40.fullmatch(commit)):
            continue                                  # K9 refuses the commit itself
        try:
            blob = git_blob(repo, commit, INTERFACES_JSON)
            requires = json.loads(blob)['requires'] if blob is not None else None
            stated = {key: requires[interface] for key, interface in names.items()} if requires is not None else None
        except (Violation, ValueError, KeyError, TypeError) as e:
            f.add('K6', f'repos.{name}: {INTERFACES_JSON} not readable: {type(e).__name__} {e}')
            continue
        if stated is None:
            f.add('K6', f'repos.{name}: {INTERFACES_JSON} missing at the pinned commit')
            continue
        for key, interface in names.items():
            want = GENESIS_RECORD[scope][key]
            if not _same_value(stated[key], [want, want]):
                f.add('K6', f'GENESIS_RECORD.{scope}.{key} is {want}, {name} states {interface} {stated[key]!r} at the '
                            f'pinned commit: the record is stale')
    commit = repos.get('match')
    if isinstance(commit, str) and HEX40.fullmatch(commit) and \
            git_blob('match', commit, ME_JOURNAL_SOURCE) != ME_JOURNAL_SCHEMA.read_bytes():
        f.add('K6', f'repos.match: the ME journal schema at the pinned commit is not schemas/{ME_JOURNAL_SCHEMA.name}: the '
                    f'harness cannot read its journal')


AERON_VERSION_CLASS = 'io/aeron/AeronVersion.class'
AERON_RE = re.compile(rb'(?<![0-9.])(1\.\d{1,3}\.\d{1,3})(?![0-9.])')


def aeron_version_of(name, path):
    """The Aeron version an artifact carries: ``io/aeron/AeronVersion.class`` of a jar, the version string of the C++ lib."""
    data = _jar_member(path, AERON_VERSION_CLASS) if name.endswith('.jar') else (Path(path).read_bytes() if Path(path).is_file() else None)
    if data is None:
        return None
    found = sorted(set(AERON_RE.findall(data)))
    return found[0].decode() if len(found) == 1 else (None if not found else ','.join(v.decode() for v in found))


def _aeron_k8(f, artifacts, aeron, schema=SCHEMA):
    """K8 reads the version from the artifacts, not only the substrate's declared strings."""
    for name, role in aeron_roles(schema).items():
        entry = artifacts.get(name)
        if not isinstance(entry, dict) or not Path(str(entry.get('path', ''))).is_file():
            continue
        found = aeron_version_of(name, entry['path'])
        want = aeron.get(role)
        if found is None:
            f.add('K8', f'{name}: {AERON_VERSION_CLASS if name.endswith(".jar") else "the Aeron version string"} unreadable')
        elif str(found) != str(want):
            f.add('K8', f'{name}: carries Aeron {found} ({AERON_VERSION_CLASS if name.endswith(".jar") else "version string"}), '
                        f'substrate.aeron.{role} is {want}')


# The number of the consensus rules both engines are cut with, and where each engine's repo lists the consensus module
# classes of a number: lines of ``<number> <sha256> <class file>``. Members of two numbers must never run in one cluster.
MEMBER_CONSENSUS = 2
MEMBER_AERON = '.github/scripts/member-aeron.sha256'


def _member_aeron_k8(f, m):
    """K8: each member jar carries the classes of MEMBER_CONSENSUS and no other, and both engines list the same ones."""
    repos = m.get('repos') if isinstance(m.get('repos'), dict) else {}
    artifacts = m.get('artifacts') if isinstance(m.get('artifacts'), dict) else {}
    lay = layout(m.get('schema'))
    listed = {}
    for name, key, repo in (('match-cluster.jar', 'match', 'match'), (lay['cluster'], lay['repo'], 'core')):
        commit, entry = repos.get(key), artifacts.get(name)
        if not (isinstance(commit, str) and HEX40.fullmatch(commit)) or not isinstance(entry, dict):
            continue                                  # K9 refuses the commit or the artifact itself
        try:
            blob = git_blob(repo, commit, MEMBER_AERON)
            lines = [line.split() for line in (blob or b'').decode().splitlines() if line.strip() and line[0] != '#']
            want = {cls: digest for number, digest, cls in lines if int(number) == MEMBER_CONSENSUS}
        except (Violation, ValueError) as e:
            f.add('K8', f'repos.{key}: {MEMBER_AERON} not readable: {type(e).__name__} {e}')
            continue
        if not want:
            f.add('K8', f'repos.{key}: {MEMBER_AERON} names no classes of cluster-consensus {MEMBER_CONSENSUS} at the '
                        f'pinned commit')
            continue
        listed[key] = want
        path = Path(str(entry.get('path', '')))
        if not path.is_file():
            continue                                  # K1 refuses the missing file
        for cls in sorted({cls for _, _, cls in lines}):
            data = _jar_member(path, cls)
            found = None if data is None else hashlib.sha256(data).hexdigest()
            if found != want.get(cls):
                f.add('K8', f'{name}: {cls} is {found and found[:12]}, cluster-consensus {MEMBER_CONSENSUS} has '
                            f'{want.get(cls, "none")[:12]}: another Aeron')
    if len({tuple(sorted(want.items())) for want in listed.values()}) > 1:
        f.add('K8', f'{MEMBER_AERON}: {" and ".join(listed)} list other classes for cluster-consensus {MEMBER_CONSENSUS}')


def load_record(f, ref):
    """The build record (``record-builds``): {name: [{source_sha, path, sha256}, ...]}, pinned by sha256 in the manifest; every
    listed build output is re-hashed."""
    if not isinstance(ref, dict) or not _rehash(f, 'build_record', ref, need_source=False):
        return {}
    try:
        record = json.loads(Path(ref['path']).read_text())
    except (OSError, ValueError):
        f.add('K1', 'build_record: unreadable')
        return {}
    for name, builds in record.items():
        for i, build in enumerate(builds):
            path = Path(str(build.get('path', '')))
            if not path.is_file() or sha256_file(path) != build.get('sha256'):
                f.add('K1', f'build_record {name}[{i}]: build output missing or re-hash differs ({path})')
    return record


def _aeron_patches(f, substrate, repos, lay):
    """``substrate.aeron_patches`` (required by a layout with ``aeron_patches``): every Aeron patch file the cluster-tools
    lock at ``repos.cluster-tools`` names, each re-hashed (K1), and exactly the lock's set of (path, sha256) (K4: the
    cut's driver files are derived from those patches and no other)."""
    if 'aeron_patches' not in substrate:
        if lay.get('aeron_patches'):
            f.add('K9', 'substrate.aeron_patches: missing (the cluster-tools lock\'s Aeron patch files, path and sha256)')
        return
    patches = substrate['aeron_patches']
    if not isinstance(patches, list):
        f.add('K9', 'substrate.aeron_patches: must be a list of {lock_path, path, sha256}')
        return
    have = set()
    for i, entry in enumerate(patches):
        what = f'substrate.aeron_patches[{i}]'
        if not _unknown(f, what, entry, AERON_PATCH_KEYS, AERON_PATCH_KEYS):
            continue
        if not (isinstance(entry.get('sha256'), str) and HEX64.fullmatch(entry['sha256'])):
            f.add('K9', f'{what}: sha256 is not 64 hex ({entry.get("sha256")!r})')
            continue
        _rehash(f, what, entry, need_source=False)
        have.add((str(entry['lock_path']), entry['sha256']))
    ct = repos.get('cluster-tools')
    blob = git_blob('cluster-tools', ct, CT_LOCK) if ct else None
    try:
        lock = json.loads(blob) if blob is not None else None
    except ValueError:
        lock = None
    if not isinstance(lock, dict):
        f.add('K4', f'substrate.aeron_patches: the cluster-tools lock at {ct} is not readable ({CT_LOCK})')
        return
    want = {(str(p.get('path')), p.get('sha256')) for p in lock.get('aeron_patches') or [] if isinstance(p, dict)}
    if have != want:
        f.add('K4', f'substrate.aeron_patches: {sorted(have)} is not the cluster-tools lock\'s {sorted(want)} at {ct}')


def _tools(f, tools, schemas, repos, record, aeron_version, cls, lay):
    """The ``tools`` block: tool-only artifacts (``TOOLS``), each the file its key names, built from the cut's core commit."""
    if tools is None:
        return
    if not isinstance(tools, dict):
        f.add('K9', 'tools: must be an object')
        return
    for name, entry in tools.items():
        what = 'tools.' + name
        spec = TOOLS.get(name)
        if spec is None:
            f.add('K9', f'{what}: unknown tool (tools: ' + ', '.join(sorted(TOOLS)) + ')')
            continue
        if not _unknown(f, what, entry, TOOL_KEYS):
            continue
        _shas(f, what, entry)
        if entry.get('kind') != 'tool':
            f.add('K9', f'{what}: kind must be tool (a tool is never a product or a service), got {entry.get("kind")!r}')
        if entry.get('main') != spec['main']:
            f.add('K9', f'{what}: main must be {spec["main"]}, got {entry.get("main")!r}')
        if Path(str(entry.get('path', ''))).name != spec['file']:
            f.add('K9', f'{what}: the file must be {spec["file"]}, got {entry.get("path")!r}')
        _rehash(f, what, entry)
        full = dict(spec, repo=lay['repo'])
        _schemas_k2(f, spec['file'], entry, schemas, full)
        _derived_k4(f, spec['file'], entry, full, repos, record, aeron_version, cls)


def tool_path(cut, name):
    """The file of a cut's tool (``tools.<name>.path``), re-hashed against the manifest; ValueError naming what is missing."""
    m = json.loads(Path(cut).read_text()) if not isinstance(cut, dict) else cut
    entry = (m.get('tools') or {}).get(name)
    if not isinstance(entry, dict) or not entry.get('path'):
        raise ValueError(f'the cut {m.get("cut_id")} has no tools.{name} entry')
    path = Path(entry['path'])
    if not path.is_file():
        raise ValueError(f'tools.{name}: {path} does not exist')
    if sha256_file(path) != entry.get('sha256'):
        raise ValueError(f'tools.{name}: {path} does not hash to the cut\'s sha256 {entry.get("sha256")}')
    return path, entry


def check_cut(m, rules=RULES, cls=None):
    """The checks over a cut manifest (``rc2-cut/2``, or an older ``rc2-cut/1``). Returns the Findings (empty = accepted)."""
    f = Findings(rules)
    if not isinstance(m, dict):
        f.add('K9', 'manifest is not an object')
        return f
    if m.get('schema') not in SCHEMAS:
        f.add('K9', f'schema must be one of {", ".join(SCHEMAS)}, got {m.get("schema")!r}')
    schema = m.get('schema')
    lay, products = layout(schema), product(schema)
    cls = cls or m.get('class')
    if cls not in CLASSES:
        f.add('K9', 'class must be one of ' + ', '.join(CLASSES) + f', got {cls!r}')
        cls = 'product'
    _unknown(f, 'manifest', m, TOP_KEYS | TOP_OPTIONAL, TOP_KEYS)
    if 'harness_commit' in m and not (isinstance(m['harness_commit'], str) and HEX40.fullmatch(m['harness_commit'])):
        f.add('K9', f'harness_commit: not a 40-hex commit ({m.get("harness_commit")!r})')
    repos = m.get('repos') if isinstance(m.get('repos'), dict) else {}
    _unknown(f, 'repos', repos, repos_of(schema))
    for repo, value in repos.items():
        if not (isinstance(value, str) and HEX40.fullmatch(value)):
            f.add('K9', f'repos.{repo}: not a 40-hex commit ({value!r})')
    schemas = m.get('schemas') if isinstance(m.get('schemas'), dict) else {}
    _unknown(f, 'schemas', schemas, SCHEMA_NAMES)
    for name, value in schemas.items():
        if not (isinstance(value, str) and HEX64.fullmatch(value)):
            f.add('K9', f'schemas.{name}: not a 64-hex sha256 ({value!r})')

    substrate = m.get('substrate') if isinstance(m.get('substrate'), dict) else {}
    _unknown(f, 'substrate', substrate, SUBSTRATE_KEYS, SUBSTRATE_KEYS - {'aeron_patches'})
    aeron = substrate.get('aeron') if isinstance(substrate.get('aeron'), dict) else {}
    _unknown(f, 'substrate.aeron', aeron, SUBSTRATE_AERON)
    versions = sorted(set(map(str, aeron.values())))
    if len(versions) > 1:
        f.add('K8', 'substrate Aeron versions differ: ' + ', '.join(f'{k} {v}' for k, v in sorted(aeron.items())))
    aeron_version = str(aeron['cpp']) if aeron.get('cpp') else None      # the C++ driver files carry the C++ Aeron version
    record = load_record(f, m.get('build_record'))
    kit_pin = substrate.get('kit_pin')
    kit_jar = substrate.get('kit_jar')
    if isinstance(kit_jar, dict) and _unknown(f, 'substrate.kit_jar', kit_jar, KIT_JAR_KEYS):
        _shas(f, 'substrate.kit_jar', kit_jar)
        _rehash(f, 'substrate.kit_jar', kit_jar)
        _derived_k4(f, 'cluster-kit.jar', kit_jar, {'repo': 'cluster-kit', 'lang': 'java'}, repos, record, aeron_version, cls)

    _aeron_patches(f, substrate, repos, lay)

    artifacts = m.get('artifacts') if isinstance(m.get('artifacts'), dict) else {}
    pins = {}
    for name, entry in artifacts.items():
        what = 'artifacts.' + name
        if name in RETIRED or RETIRED_FILE.search(name) or (isinstance(entry, dict) and RETIRED_FILE.search(str(entry.get('path', '')))):
            f.add('K5', f'{what}: retired artifact in a core-topology manifest')
            if isinstance(entry, dict):
                _rehash(f, what, entry)
            continue
        if TEST_BUILD.search(name) or (isinstance(entry, dict) and TEST_BUILD.search(str(entry.get('path', '')))):
            if cls == 'product':
                f.add('K3', f'{what}: test or negative build in a product kind')
            else:
                f.add('K9', f'{what}: a test build is never a cut artifact (rig kinds stage it from their own build)')
            continue
        spec = products.get(name)
        if spec is None:
            f.add('K9', f'{what}: unknown artifact key (one artifact per role; a per-member key is unknown by design)')
            base = products.get(name.split('@', 1)[0])
            if base is not None and isinstance(entry, dict):      # rows 41, 52: the second jar's bytes are judged too
                _derived_k4(f, name, {**entry, 'derivation': entry.get('derivation', 'attested')}, base, repos, record,
                            aeron_version, 'product')
            continue
        if not _unknown(f, what, entry, ARTIFACT_KEYS):
            continue
        _shas(f, what, entry)
        if entry.get('kind') != 'product':
            f.add('K9', f'{what}: kind must be product, got {entry.get("kind")!r}')
        _rehash(f, what, entry)
        _schemas_k2(f, name, entry, schemas, spec)
        _derived_k4(f, name, entry, spec, repos, record, aeron_version, cls)
        if spec.get('engine') and Path(str(entry.get('path', ''))).is_file():
            pins[name] = kit_pin_of(entry['path'])
    missing = sorted(set(products) - set(artifacts))
    if missing:
        f.add('K9', 'artifacts: missing ' + ', '.join(missing))
    distinct = sorted({str(v) for v in pins.values()})
    if len(distinct) > 1:
        f.add('K10', 'engine jars built against different cluster-kit pins: ' + ', '.join(f'{k} {v}' for k, v in sorted(pins.items())))
    for name, pin in sorted(pins.items()):
        if pin != kit_pin:
            f.add('K10', f'{name}: cluster-kit pin {pin} is not the substrate kit_pin {kit_pin}')

    harness = m.get('harness') if isinstance(m.get('harness'), dict) else {}
    for name, entry in harness.items():
        what = 'harness.' + name
        if name not in HARNESS:
            f.add('K9', f'{what}: unknown harness key')
            continue
        if not _unknown(f, what, entry, HARNESS_KEYS, {'path', 'sha256', 'kind', 'driver_mode'}):
            continue
        _shas(f, what, entry)
        if entry.get('kind') != 'harness':
            f.add('K9', f'{what}: kind must be harness (never product)')
        if entry.get('driver_mode') not in ('embedded', 'external'):
            f.add('K7', f'{what}: driver mode must be embedded or external, got {entry.get("driver_mode")!r}')
        _rehash(f, what, entry, need_source=False)
        if entry.get('source_path'):
            src = {'path': entry['source_path'], 'sha256': entry.get('source_sha256')}
            _rehash(f, what + ' source', src, need_source=False)

    _harness_at_commit(f, m, harness, repos)
    _aeron_k8(f, artifacts, aeron, schema)
    _tools(f, m.get('tools'), schemas, repos, record, aeron_version, cls, lay)

    genesis = m.get('genesis') if isinstance(m.get('genesis'), dict) else {}
    _unknown(f, 'genesis', genesis, GENESIS_KEYS)
    me = genesis.get('me') if isinstance(genesis.get('me'), dict) else {}
    core = genesis.get('core') if isinstance(genesis.get('core'), dict) else {}
    _unknown(f, 'genesis.me', me, ME_GENESIS_KEYS)
    _unknown(f, 'genesis.core', core, CORE_GENESIS_KEYS)
    for scope, block in (('me', me), ('core', core)):
        for key, want in GENESIS_RECORD[scope].items():
            got = block.get(key)
            if key not in block:
                f.add('K6', f'genesis.{scope}.{key} is missing: it must be {want!r}')
            elif not _same_value(got, want):
                f.add('K6', f'genesis.{scope}.{key} must be {want!r}, got {got!r}')
    ids = {me.get('genesisId'), core.get('genesisId')}
    if len(ids) != 1:
        f.add('K6', 'genesis: two different genesisId values ' + ', '.join(map(repr, sorted(ids, key=repr))))
    import core_contracts
    if cls == 'product' and ids not in ({PER_GENESIS}, {core_contracts.GENESIS_DERIVATION}):
        f.add('K6', f'genesis: a product kind fills genesisId per genesis ("{PER_GENESIS}" or the per-run derivation '
                    f'"{core_contracts.GENESIS_DERIVATION}"), never a constant')

    profiles = m.get('driver_profiles') if isinstance(m.get('driver_profiles'), dict) else {}
    _unknown(f, 'driver_profiles', profiles, PROFILE_NAMES)
    for profile, procs in profiles.items():
        if not isinstance(procs, dict):
            f.add('K9', f'driver_profiles.{profile}: must be an object')
            continue
        _unknown(f, f'driver_profiles.{profile}', procs, PROCESSES)
        for proc, mode in procs.items():
            if mode not in ('external', 'embedded'):
                f.add('K7', f'driver_profiles.{profile}.{proc}: {mode!r} is neither external nor embedded')
            elif profile == 'prod' and mode == 'embedded':
                f.add('K7', f'driver_profiles.prod.{proc}: embedded in the prod profile (production is external aeronmd)')
    retired = m.get('retired')
    if not isinstance(retired, list) or not lay['retired'] <= set(retired):
        f.add('K9', 'retired: must list ' + ', '.join(sorted(lay['retired'])))
    for member, block in (m.get('members') or {}).items() if isinstance(m.get('members'), dict) else ():
        entry = block.get('artifact') if isinstance(block, dict) else None
        base = products.get({'me': 'match-cluster.jar', 'ae': lay['cluster']}.get(str(member)[:2], ''))
        if base is not None and isinstance(entry, dict):          # row 41: a per-member jar is unknown and not derived
            _derived_k4(f, f'members.{member}.artifact', {**entry, 'derivation': entry.get('derivation', 'attested')}, base,
                        repos, record, aeron_version, 'product')
    return f


# ------------------------------------------------------------------ fixture manifests derived from the cut

FIXTURE_NAMES = fixture_names()


def _cut_index(cut):
    index = {}
    for name, entry in (cut.get('artifacts') or {}).items():
        index[entry['sha256']] = ('artifacts', name, entry.get('source_sha'))
    for name, entry in (cut.get('harness') or {}).items():
        index.setdefault(entry['sha256'], ('harness', name, None))
    return index


def check_fixture(m, cut, cls, rules=RULES):
    """A fixture manifest derived from the cut stages only the cut's bytes. Every staged file is found in the cut by sha256:
    a product artifact (its role and source must agree) or a harness program; a ``*_b`` or negative target is refused in a
    product kind."""
    import core_contracts
    f = Findings(rules)
    cut_findings = check_cut(cut, rules, cls=cut.get('class'))
    for rule, text in cut_findings.items:
        f.add(rule, 'cut: ' + text)
    index = _cut_index(cut)
    tools = {e.get('sha256'): n for n, e in (cut.get('tools') or {}).items() if isinstance(e, dict)}

    def staged(what, entry, name=None):
        if not isinstance(entry, dict):
            return
        if not _rehash(f, what, entry, need_source=False):
            return
        hit = index.get(entry['sha256'])
        if entry['sha256'] in tools:
            # a tool-only artifact (the core-bridge jar of tools.core-dump) staged into a fixture is the Java bridge run as a
            # service: retired, whatever the slot
            f.add('K5', f'{what}: tools.{tools[entry["sha256"]]} is a tool-only artifact; staging it is the retired Java bridge')
            return
        if hit is None:
            f.add('K4', f'{what}: sha256 {entry["sha256"]} is not an artifact of cut {cut.get("cut_id")}')
            return
        block, cut_name, source = hit
        if name is not None and block == 'artifacts' and cut_name != name:
            f.add('K4', f'{what}: carries the bytes of {cut_name}, not of {name}')
        if 'source_sha' in entry and source is not None and entry['source_sha'] != source:
            f.add('K4', f'{what}: source_sha {entry["source_sha"]} != the cut\'s {source} for {cut_name}')

    artifacts = m.get('artifacts') or {}
    for key, entry in artifacts.items():
        if entry is None:
            continue
        what = 'artifacts.' + key
        if key in (core_contracts.GATEWAY_TEST_ARTIFACTS | core_contracts.PROJECTION_TEST_ARTIFACTS
                   | core_contracts.MARKETDATA_TEST_ARTIFACTS):
            _gateway_test_artifact(f, what, key, entry, m, cut, cls)
            for lib, lentry in ((entry or {}).get('libs') or {}).items():
                staged(f'{what}.libs.{lib}', lentry, lib)
            continue
        if key == 'marketdata':
            _marketdata_artifact(f, what, entry, cut, cls, staged)
            for lib, lentry in ((entry or {}).get('libs') or {}).items():
                staged(f'{what}.libs.{lib}', lentry, lib)
            continue
        if key.endswith('_b') and cls == 'product':
            f.add('K3', f'{what}: a second build ({key}) in a product kind')
        target = entry.get('target') if isinstance(entry, dict) else None
        if target and TEST_BUILD.search(target):
            if cls == 'product':
                f.add('K3', f'{what}: negative target {target} in a product kind')
            # rig kinds: a negative target is a RED control built from the cut's cluster-tools sha (binary-build-info)
            if isinstance(entry, dict) and _rehash(f, what, entry):
                want = (cut.get('repos') or {}).get('cluster-tools')
                if entry.get('source_sha') != want or want.encode() not in Path(entry['path']).read_bytes():
                    f.add('K4', f'{what}: negative target {target} is not a build of the cut\'s cluster-tools {want}')
            continue
        staged(what, entry, fixture_names(cut.get('schema')).get(key))
        for lib, lentry in ((entry or {}).get('libs') or {}).items():
            staged(f'{what}.libs.{lib}', lentry, lib)
    # In a rig kind a negative target is a RED's (a s17-red* kind) or the declared A03 phase 1
    # (an A03 kind, ct_forwarder_nc_norelease as forwarder_b in both forwarder slots, build A as forwarder);
    # any other GREEN kind stages real builds only
    kind = str(m.get('manifest_kind') or '')
    negatives = sorted(k for k, e in artifacts.items() if isinstance(e, dict) and e.get('target')
                       and TEST_BUILD.search(str(e['target'])))
    if negatives and cls != 'product' and not (kind.split('-', 1)[1:] or [''])[0].startswith('red') \
            and not (core_contracts.a03_phase1_declared(m) and negatives == ['forwarder_b']):
        f.add('K3', f'{kind}: negative target(s) {", ".join(negatives)} in a GREEN rig kind: only a RED kind or the declared '
                    'A03 phase 1 stages one')
    for block in ('engine_libs', 'projector_libs', 'probe_libs'):
        for lib, lentry in (m.get(block) or {}).items():
            if lib in product(cut.get('schema')):
                staged(f'{block}.{lib}', lentry, lib)
    for key in ('core_probe', 'journal_probe', 't1_me_driver', 't1_core_driver'):
        if key in m:
            waived = drifted_probe(m, cut, cls, key)
            if waived:
                f.waived.append(waived)
                continue
            staged(key, {'path': m[key]['path'], 'sha256': m[key]['sha256']})
    if m.get('manifest_kind') and not core_contracts.cut_derived(m['manifest_kind']):
        f.add('K9', f'manifest_kind {m["manifest_kind"]} is not derived from a cut')
    # The derived manifest runs the cut's harness, clean; a rig manifest may waive the drift with a named reason
    # (harness_drift, recorded), never a product or nightly one
    drift = []
    if m.get('harness_commit') != cut.get('harness_commit'):
        drift.append(f'harness_commit {m.get("harness_commit")} is not the cut\'s harness_commit {cut.get("harness_commit")}')
    if m.get('harness_dirty') is not False:
        drift.append(f'built from a dirty harness (harness_dirty {m.get("harness_dirty")!r}; needs false)')
    waiver = m.get('harness_drift')
    if drift and isinstance(waiver, dict) and waiver.get('reason') and cls == 'rig':
        f.waived.extend(drift)
    else:
        for text in drift:
            f.add('K4', text)
    if cls == 'product':
        for key in ('engine_driver', 'projector_driver'):
            if m.get(key, 'embedded') == 'embedded' and m.get('topology') == 'core':
                f.add('K7', f'{key}: embedded in a product kind (production is external aeronmd)')
    return f


def build_tree_setting(path, key):
    """The value of ``key`` in the CMakeCache.txt of the build tree that holds ``path`` (the nearest parent that has one),
    or None: how a test build that carries no stamp names the commit and the options it was configured with."""
    for parent in Path(path).resolve().parents:
        cache = parent / 'CMakeCache.txt'
        if cache.is_file():
            for line in cache.read_text(errors='replace').splitlines():
                name, _, value = line.partition('=')
                if name.split(':', 1)[0] == key:
                    return value
            return None
    return None


def drifted_probe(m, cut, cls, key, source=CORE_PROBE_SOURCE):
    """The waiver text when a rig manifest with a named harness_drift waiver stages a core probe that is not the cut's but
    was compiled from this harness tree's CoreProbe.java (its recorded source equals that file byte for byte and the jar
    is the bytes it names); else None. A probe of a drifted harness is part of that drift: a product or nightly manifest
    never carries the waiver, and a probe that matches neither the cut nor this tree stays refused."""
    if key != 'core_probe' or cls != 'rig':
        return None
    waiver, entry = m.get('harness_drift'), m.get(key)
    if not (isinstance(waiver, dict) and waiver.get('reason')) or not isinstance(entry, dict):
        return None
    if entry.get('sha256') == ((cut.get('harness') or {}).get(key) or {}).get('sha256'):
        return None
    try:
        jar = hashlib.sha256(Path(entry['path']).read_bytes()).hexdigest()
        here = hashlib.sha256(Path(source).read_bytes()).hexdigest()
        compiled = hashlib.sha256(Path(entry['source_path']).read_bytes()).hexdigest()
    except (OSError, KeyError, TypeError):
        return None
    if jar != entry.get('sha256') or compiled != entry.get('source_sha256') or compiled != here:
        return None
    return (f'{key}: compiled from this harness tree\'s CoreProbe.java ({here[:12]}), not the cut\'s probe '
            f'(harness_drift: {waiver["reason"]})')


def _marketdata_artifact(f, what, entry, cut, cls, staged):
    """The market-data slot's oe-marketdata: the cut's own artifact when the cut lists it; until a cut layout does, in a
    rig kind only, a product build of the cut's gateway commit (it carries the cut's gateway sha, its stamp, and sits in a
    build tree configured with no control define). A product kind stages the cut's bytes only."""
    if 'oe-marketdata' in (cut.get('artifacts') or {}):
        staged(what, entry, 'oe-marketdata')
        return
    if cls == 'product':
        f.add('K4', f'{what}: oe-marketdata is not an artifact of cut {cut.get("cut_id")} (a product kind stages the cut\'s bytes only)')
        return
    if not _rehash(f, what, entry):
        return
    want = (cut.get('repos') or {}).get('gateway')
    if not want or entry.get('source_sha') != want or want.encode() not in Path(entry['path']).read_bytes():
        f.add('K4', f'{what}: oe-marketdata is not a build of the cut\'s gateway {want}')
    flags = (build_tree_setting(entry['path'], 'CMAKE_CXX_FLAGS') or '').split()
    control = build_tree_setting(entry['path'], 'OE_PROJECTOR_CONTROL')
    if any(flag.startswith('-D') for flag in flags) or control:
        f.add('K3', f'{what}: oe-marketdata from a build tree with a control define ({" ".join(flags)} {control or ""})'.rstrip())


def _gateway_test_artifact(f, what, key, entry, m, cut, cls):
    """A test-only gateway slot artifact (core_contracts.GATEWAY_TEST_ARTIFACTS): refused in a product kind (K3); in a rig
    kind it must be a build of the cut's own commit: gateway_nc carries the cut's gateway sha (its stamp), the session
    stub sits in a cluster-tools build tree configured at the cut's commit with CT_SESSION_STUB=ON, and the HTTP shim is
    the byte copy of gateway_shim.py at the harness commit, the projection stand-in of projector_stub.py (a rig manifest's
    harness_drift waiver covers a shim or stand-in of an uncommitted harness, recorded). history_projector_nc carries the
    cut's gateway sha and sits in a gateway build tree configured with OE_PROJECTOR_CONTROL = its one define."""
    if cls == 'product':
        f.add('K3', f'{what}: a test-only build ({key}) in a product kind')
        return
    if not _rehash(f, what, entry):
        return
    repos = cut.get('repos') or {}
    if key == 'gateway_nc':
        want = repos.get('gateway')
        if not want or entry.get('source_sha') != want or want.encode() not in Path(entry['path']).read_bytes():
            f.add('K4', f'{what}: gateway_nc is not a build of the cut\'s gateway {want}')
        # The build tree that holds the binary was configured with the control defines the entry names, nothing else
        flags = (build_tree_setting(entry['path'], 'CMAKE_CXX_FLAGS') or '').split()
        named = sorted('-D' + d for d in entry.get('defines') or [])
        if sorted(flags) != named:
            f.add('K4', f'{what}: gateway_nc build tree CMAKE_CXX_FLAGS {flags} is not the defines {named}')
    elif key == 'history_projector_nc':
        want = repos.get('gateway')
        if not want or entry.get('source_sha') != want or want.encode() not in Path(entry['path']).read_bytes():
            f.add('K4', f'{what}: history_projector_nc is not a build of the cut\'s gateway {want}')
        control = build_tree_setting(entry['path'], 'OE_PROJECTOR_CONTROL')
        named = '+'.join(entry.get('defines') or [])
        if not named or control != named:
            f.add('K4', f'{what}: history_projector_nc build tree OE_PROJECTOR_CONTROL {control!r} is not the defines {named!r}')
    elif key == 'marketdata_nc':
        # a test build of oe-marketdata: the cut's gateway sha (its stamp), in a build tree whose CMAKE_CXX_FLAGS are
        # exactly the test defines the entry names
        want = repos.get('gateway')
        if not want or entry.get('source_sha') != want or want.encode() not in Path(entry['path']).read_bytes():
            f.add('K4', f'{what}: marketdata_nc is not a build of the cut\'s gateway {want}')
        flags = (build_tree_setting(entry['path'], 'CMAKE_CXX_FLAGS') or '').split()
        named = sorted('-D' + d for d in entry.get('defines') or [])
        if not named or sorted(flags) != named:
            f.add('K4', f'{what}: marketdata_nc build tree CMAKE_CXX_FLAGS {flags} is not the defines {named}')
    elif key == 'session_stub':
        want = repos.get('cluster-tools')
        configured = build_tree_setting(entry['path'], 'CT_BUILD_SOURCE_SHA')
        stub = build_tree_setting(entry['path'], 'CT_SESSION_STUB')
        if not want or entry.get('source_sha') != want or configured != want or stub != 'ON':
            f.add('K4', f'{what}: session_stub is not a CT_SESSION_STUB build of the cut\'s cluster-tools {want} '
                        f'(build tree CT_BUILD_SOURCE_SHA {configured}, CT_SESSION_STUB {stub})')
    elif key in ('gateway_stub', 'projector_stub'):
        rel = GATEWAY_SHIM if key == 'gateway_stub' else PROJECTOR_STUB
        blob = git_blob('tools', m.get('harness_commit'), rel) if m.get('harness_commit') else None
        same = blob is not None and hashlib.sha256(blob).hexdigest() == entry.get('sha256')
        if not same:
            text = f'{what}: the {"shim" if key == "gateway_stub" else "stand-in"} is not {rel} at harness_commit {m.get("harness_commit")}'
            waiver = m.get('harness_drift')
            if isinstance(waiver, dict) and waiver.get('reason') and cls == 'rig':
                f.waived.append(text)
            else:
                f.add('K4', text)


# The arm64 sibling of a cut. The cut's C++ binaries are x86 builds of the dev box and the demo box is aarch64, so the box
# runs arm64 builds of the same commits: the files of the gateway and cluster-tools publish jobs (their CI manifests give
# the sha256) and the tools Go binaries, cross-built twice from the cut's tools commit (arm64_sibling.py go-build). An arm64
# file cannot be byte-equal to its x86 cut artifact; it is tied to the cut by source sha instead. K11 accepts the sibling
# only when every artifact's declared source sha AND the source sha the binary itself carries are the commit the cut names
# for its repo.
SIBLING_SCHEMA = 'arm64-sibling/1'
SIBLING_KEYS = {'schema', 'cut_id', 'cut_sha256', 'arch', 'artifacts'}
SIBLING_COMMON = {'repo', 'path', 'sha256', 'source_sha', 'origin'}
# per origin: the keys an entry of that origin carries besides SIBLING_COMMON
SIBLING_ORIGINS = {
    'ci-publish': {'published', 'reported_sha'},             # a publish job's file, under <repo>/<source sha>/ in S3
    'go-cross-build': {'builds', 'go_version', 'reported_sha'},  # a Go tool built twice on the dev box, byte-equal
}
# The Aeron driver files carry no source sha of their own; like K4 they are held to the substrate's C++ Aeron version
AERON_DRIVER_FILES = ('aeronmd', 'libaeron_driver.so', 'libaeron.so')
# The tools Go binaries of the sibling (not cut artifacts): name -> the package directory in tools.
GO_TOOLS = {'market-sim': 'market-sim', 'obs-sampler': 'obs-sampler'}
# arm64 binaries a publish job ships that a cut of an older layout does not list: accepted with their repo's rule, not
# required (rc2-cut/5 lists oe-marketdata and ct-genesis, which makes them required through the cut's own artifacts)
SIBLING_PUBLISHED = {'oe-marketdata': 'gateway', 'ct-genesis': 'cluster-tools'}
SIBLING_DERIVE = 'arm64 set does not derive from the cut: {}'
SIBLING_GO_REPRO = 'go build is not reproducible: {}'


def sibling_repo(name, cut):
    """The repo an arm64 sibling artifact comes from, or None for a name the sibling does not know."""
    spec = product((cut or {}).get('schema')).get(name)
    if spec is not None and spec['lang'] == 'cpp':
        return spec['repo']
    if name in GO_TOOLS:
        return 'tools'
    return SIBLING_PUBLISHED.get(name)


def sibling_required(cut):
    """The names the sibling of ``cut`` must list: every C++ artifact the cut names, and every Go tool."""
    products = product((cut or {}).get('schema'))
    cpp = {n for n in ((cut or {}).get('artifacts') or {}) if products.get(n, {}).get('lang') == 'cpp'}
    return cpp | set(GO_TOOLS)


def check_sibling(m, cut, rules=RULES, cut_sha256=None):
    """K11 (and K1/K9 on its entries): an arm64 sibling manifest against the cut it names. Empty Findings = accepted."""
    f = Findings(rules)
    if not isinstance(m, dict):
        f.add('K9', 'sibling manifest is not an object')
        return f
    if not isinstance(cut, dict) or cut.get('schema') not in SCHEMAS:
        f.add('K9', 'an arm64 sibling manifest is checked against its cut: --cut <rc2-cut-manifest.json>')
        return f
    _unknown(f, 'sibling', m, SIBLING_KEYS)
    if m.get('arch') != 'arm64':
        f.add('K9', f'sibling.arch must be arm64, got {m.get("arch")!r}')
    if not (isinstance(m.get('cut_sha256'), str) and HEX64.fullmatch(m['cut_sha256'])):
        f.add('K9', f'sibling.cut_sha256: not a 64-hex sha256 ({m.get("cut_sha256")!r})')
    if m.get('cut_id') != cut.get('cut_id'):
        f.add('K11', f'arm64 set names another cut: {m.get("cut_id")} (the cut is {cut.get("cut_id")})')
    elif cut_sha256 is not None and m.get('cut_sha256') != cut_sha256:
        f.add('K11', f'arm64 set names another cut manifest: cut_sha256 {m.get("cut_sha256")} (the cut file is {cut_sha256})')
    repos = cut.get('repos') if isinstance(cut.get('repos'), dict) else {}
    aeron = str(((cut.get('substrate') or {}).get('aeron') or {}).get('cpp') or '')
    artifacts = m.get('artifacts') if isinstance(m.get('artifacts'), dict) else {}
    if not isinstance(m.get('artifacts'), dict):
        f.add('K9', 'sibling.artifacts must be an object')
    for name in sorted(sibling_required(cut) - set(artifacts)):
        f.add('K11', f'arm64 set misses an artifact: {name}')
    for name, entry in sorted(artifacts.items()):
        what = 'sibling.' + name
        want_repo = sibling_repo(name, cut)
        if want_repo is None:
            f.add('K9', f'{what}: not a C++ artifact of the cut, a published arm64 binary or a Go tool')
            continue
        if not isinstance(entry, dict):
            f.add('K9', f'{what}: must be an object')
            continue
        origin = entry.get('origin')
        if origin not in SIBLING_ORIGINS:
            f.add('K9', f'{what}.origin must be one of ' + ', '.join(sorted(SIBLING_ORIGINS)) + f', got {origin!r}')
            continue
        if (origin == 'go-cross-build') != (name in GO_TOOLS):
            f.add('K9', f'{what}: origin {origin} is the ' + ('Go tools\' origin only' if origin == 'go-cross-build'
                                                             else 'origin of a published binary; a Go tool is go-cross-build'))
        driver_file = name in AERON_DRIVER_FILES
        allowed = SIBLING_COMMON | SIBLING_ORIGINS[origin]
        _unknown(f, what, entry, allowed, allowed - ({'reported_sha'} if driver_file else set()))
        if driver_file and 'reported_sha' in entry:
            f.add('K9', f'{what}.reported_sha: an Aeron driver file carries the Aeron version, not a source sha')
        _shas(f, what, entry)
        _rehash(f, what, entry)
        want = repos.get(want_repo)
        derived = isinstance(want, str) and bool(HEX40.fullmatch(want))
        derived = derived and entry.get('repo') == want_repo and entry.get('source_sha') == want
        path = Path(str(entry.get('path', '')))
        blob = path.read_bytes() if path.is_absolute() and path.is_file() and not path.is_symlink() else b''
        if driver_file:
            # the substrate's C++ Aeron version, as K4 holds the x86 driver files to it
            derived = derived and bool(aeron) and aeron.encode() in blob
        else:
            # the commit the binary itself reports: declared, and carried in its bytes (the arch-independent read of what
            # `<binary> --version` prints; the publish job and the box self-check run it on arm64)
            reported = entry.get('reported_sha')
            derived = derived and reported == want and want.encode() in blob
        if origin == 'ci-publish':
            derived = derived and entry.get('published') == f'{want_repo}/{want}/'
        if not derived:
            f.add('K11', SIBLING_DERIVE.format(name))
        if origin == 'go-cross-build':
            builds = entry.get('builds')
            ok = (isinstance(builds, list) and len(builds) >= 2 and all(isinstance(b, str) and HEX64.fullmatch(b) for b in builds)
                  and len(set(builds)) == 1 and builds[0] == entry.get('sha256'))
            if not ok:
                f.add('K11', SIBLING_GO_REPRO.format(name))
            if not (isinstance(entry.get('go_version'), str) and entry['go_version'].startswith('go')):
                f.add('K9', f'{what}.go_version: the toolchain of the two builds (`go env GOVERSION`), got {entry.get("go_version")!r}')
    return f


def check(manifest, cut=None, cls=None, rules=RULES, cut_sha256=None):
    if isinstance(manifest, dict) and manifest.get('schema') == SIBLING_SCHEMA:
        return check_sibling(manifest, cut, rules, cut_sha256)
    if isinstance(manifest, dict) and manifest.get('schema') in SCHEMAS:
        f = check_cut(manifest, rules, cls)
        _schema_ids_k12(f, manifest)              # cut time only: a fixture check re-reads the cut, not the repos
        _engine_interfaces_k6(f, manifest)
        _member_aeron_k8(f, manifest)
        return f
    if cut is None:
        f = Findings(rules)
        f.add('K9', 'a fixture manifest is checked against its cut: --cut <rc2-cut-manifest.json>')
        return f
    return check_fixture(manifest, cut, cls or 'rig', rules)


def record_builds(out, specs):
    """``<name>=<repo>:<source_sha>:<path>[,<path>...]``: the build outputs of the cut recipe with their sha256 (the K4 record)."""
    record = {}
    for spec in specs:
        name, _, rest = spec.partition('=')
        repo, source, paths = rest.split(':', 2)
        if not HEX40.fullmatch(source):
            raise SystemExit(f'{name}: source sha must be 40 hex')
        for path in paths.split(','):
            p = Path(path).absolute()
            record.setdefault(name, []).append({'repo': repo, 'source_sha': source, 'path': str(p), 'sha256': sha256_file(p)})
    Path(out).write_text(json.dumps(record, indent=1, sort_keys=True) + '\n')
    return record



# ------------------------------------------------------------------ the recording log and the genesisId log reader

RECORDING_LOG_ENTRY = 64                      # Aeron RecordingLog: recordingId, termId, base, logPosition, timestamp, serviceId, type
ENTRY_TYPES = {0: 'TERM', 1: 'SNAPSHOT', 2: 'STANDBY_SNAPSHOT'}
ENTRY_INVALID = 1 << 31
FRAME_HEADER = 32                             # Aeron data frame header; payload follows, frames are 32-byte aligned
FLAG_BEGIN, FLAG_END = 0x80, 0x40
CLUSTER_SCHEMA_ID, SESSION_MESSAGE_TEMPLATE = 111, 1     # the cluster SessionMessageHeader in front of every log message
CORE_CONFIG_TEMPLATE = 70
AE_MEMBERS = ('ae0', 'ae1', 'ae2')
ME_MEMBERS = ('me0', 'me1', 'me2')


def recording_log(path):
    """The entries of a cluster ``recording.log`` (fixed 64-byte entries, the same layout in the tag's Aeron and)."""
    import struct
    data = Path(path).read_bytes()
    if len(data) % RECORDING_LOG_ENTRY:
        raise ValueError(f'{path}: not a whole number of 64-byte entries ({len(data)} bytes)')
    out = []
    for offset in range(0, len(data), RECORDING_LOG_ENTRY):
        rid, term, base, position, stamp, service, kind = struct.unpack_from('<qqqqqii', data, offset)
        raw = kind & 0xFFFFFFFF
        out.append({'recording_id': rid, 'term_id': term, 'base': base, 'log_position': position, 'timestamp': stamp,
                    'service_id': service, 'type': ENTRY_TYPES.get(raw & ~ENTRY_INVALID, f'UNKNOWN({raw & ~ENTRY_INVALID})'),
                    'valid': not raw & ENTRY_INVALID})
    return out


def snapshot_count(path):
    """Valid SNAPSHOT entries in a recording.log (the seed witness and the row-51 precheck)."""
    return sum(1 for e in recording_log(path) if e['type'] == 'SNAPSHOT' and e['valid'])


def log_frames(data):
    """(offset, payload) of every data frame in an archive segment, fragments reassembled; stops at the first unwritten frame."""
    import struct
    offset, partial = 0, None
    while offset + FRAME_HEADER <= len(data):
        length, _, flags, kind = struct.unpack_from('<iBBH', data, offset)
        if length <= 0:
            break
        if kind == 1:
            payload = data[offset + FRAME_HEADER: offset + length]
            if flags & (FLAG_BEGIN | FLAG_END) == FLAG_BEGIN | FLAG_END:
                yield offset, payload
            elif flags & FLAG_BEGIN:
                partial = (offset, bytearray(payload))
            elif partial is not None:
                partial[1].extend(payload)
                if flags & FLAG_END:
                    yield partial[0], bytes(partial[1])
                    partial = None
        offset += (length + 31) & ~31


def load_money_schema(source, version=None):
    """The money schema layout: a schema XML path, or a core jar (its ``sbe/money-schema.xml``, the bytes K2 checks). A
    fixture reads it from the cut's core jar, so the layout is the cut's own version; ``version`` also requires it."""
    import sbe_layout
    import tempfile
    source = Path(source)
    if source.suffix == '.jar':
        data = _jar_member(source, MONEY_SCHEMA_MEMBER)
        if data is None:
            raise ValueError(f'{source}: no {MONEY_SCHEMA_MEMBER}')
        with tempfile.NamedTemporaryFile('wb', suffix='.xml', delete=False) as out:
            out.write(data)
        try:
            return sbe_layout.load(out.name, version)
        finally:
            Path(out.name).unlink()
    return sbe_layout.load(source, version)


def core_config_frames(member_dir, schema):
    """The CoreConfig (template 70) frames of one AE member's LOG recordings (the TERM entries of its recording.log; snapshot
    recordings are not walked): the core's own replicated bytes (read from the recordings as they are; no engine change).
    A frame of another money schema version than ``schema`` (the cut's) is refused, as ``sbe_layout`` refuses it: a cut is
    one wire version and a clean genesis, so such a frame means the log is not this cut's."""
    import struct
    import sbe_layout
    base = Path(member_dir) / 'state'
    log = base / 'cluster' / 'recording.log'
    recordings = sorted({e['recording_id'] for e in recording_log(log) if e['type'] == 'TERM'})
    message = schema.messages[CORE_CONFIG_TEMPLATE]
    frames = []
    for rid in recordings:
        segments = sorted((base / 'archive').glob(f'{rid}-*.rec'), key=lambda p: int(p.stem.split('-')[1]))
        for segment in segments:
            for offset, payload in log_frames(segment.read_bytes()):
                if len(payload) < 8:
                    continue
                block, template, schema_id, _ = struct.unpack_from('<HHHH', payload, 0)
                if template != SESSION_MESSAGE_TEMPLATE or schema_id != CLUSTER_SCHEMA_ID:
                    continue
                app = payload[8 + block:]
                if len(app) < 8:
                    continue
                _, template, schema_id, version = struct.unpack_from('<HHHH', app, 0)
                if template != CORE_CONFIG_TEMPLATE or schema_id != schema.schema_id:
                    continue
                if version != schema.version:
                    raise sbe_layout.SchemaError(f'{segment.name} offset {offset}: CoreConfig of money schema version '
                                                 f'{version}, the cut\'s schema is version {schema.version}')
                row = {'recording': rid, 'file': segment.name, 'path': str(segment), 'offset': offset, 'schema_version': version}
                row.update({f.name: f.decode(app, 8, schema.order) for f in message.fields if f.since <= version})
                frames.append(row)
    return {'recordings': recordings, 'frames': frames}


def genesis_reader(state_root, schema, members=AE_MEMBERS):
    """The core's recorded genesisId per AE member (the genesisId of the first CoreConfig 1 in its log), compared
    across members. A later CoreConfig with another id (a refused re-genesis) is listed, never taken."""
    if not hasattr(schema, 'messages'):
        schema = load_money_schema(schema)
    out = {'source': 'AE log recordings: CoreConfig (template 70) frames, release_cut.genesis_reader', 'members': {}}
    firsts, ids = {}, set()
    for member in members:
        directory = Path(state_root) / 'state' / member
        if not (directory / 'state' / 'cluster' / 'recording.log').is_file():
            out['members'][member] = {'error': 'no recording.log', 'frames': [], 'recordings': []}
            continue
        row = core_config_frames(directory, schema)
        first = next((f.get('genesisId') for f in row['frames'] if f.get('configVersion') == 1), None)
        if first is None and row['frames']:
            first = row['frames'][0].get('genesisId')
        row['genesis_id'] = first
        ids.update(f.get('genesisId') for f in row['frames'] if f.get('genesisId') is not None)
        out['members'][member] = row
        if first is not None:
            firsts[member] = first
    values = set(firsts.values())
    out['equal'] = len(values) == 1 and len(firsts) == len(members)
    if not firsts:
        out.update(status='not observable', genesis_id=None)
    elif not out['equal']:
        out.update(status='members differ', genesis_id=None)
    else:
        out.update(status='observed', genesis_id=values.pop())
    out['other_ids_in_log'] = sorted(ids - {out['genesis_id']}) if out['genesis_id'] is not None else sorted(ids)
    return out


# ------------------------------------------------------------------ the runtime audit

SLOT_ROLES = ('fwd0', 'fwd1', 'bridge0', 'bridge1')
VERSION_RE = re.compile(rb'\x00(1\.\d{1,3}\.\d{1,3})\x00')


def audit_expected(m, registry=None):
    """{role: {'files': [{path, sha256, what}], 'build': C++ source sha or None, 'aeron_version_of': in-container aeronmd path}}:
    what each process of the manifest must run, at its in-container path (the staging of core_fixture.stage_artifacts). A slot a
    replace_slot swapped (registry ``slot_override``) is expected on its new artifact."""
    registry = registry or {}
    art = m['artifacts']
    out = {}

    def aeronmd(libs, where):
        entry = (libs or {}).get('aeronmd')
        return [{'path': where + '/aeronmd', 'sha256': entry['sha256'], 'what': 'aeronmd'}] if entry else []

    for engine in ('me', 'ae'):
        for i in range(3):
            files = [{'path': f'/artifacts/{engine}.jar', 'sha256': art[engine]['sha256'], 'what': f'{engine} jar'}]
            if m.get('engine_driver') == 'external':
                files += aeronmd(m.get('engine_libs'), '/artifacts/engine_libs')
            out[f'{engine}{i}'] = {'files': files, 'build': None,
                                   'aeron_version_of': files[-1]['path'] if len(files) > 1 else None}
    if art.get('projector'):
        files = [{'path': '/artifacts/projector.jar', 'sha256': art['projector']['sha256'], 'what': 'projector jar'}]
        if m.get('projector_driver') == 'external':
            files += aeronmd(m.get('projector_libs'), '/artifacts/projector_libs')
        out['projector'] = {'files': files, 'build': None, 'aeron_version_of': files[-1]['path'] if len(files) > 1 else None}
    overrides = registry.get('slot_override') or {}
    for slot in SLOT_ROLES:
        name = overrides.get(slot, (m.get('slot_artifacts') or {}).get(slot))
        entry = art.get(name) if name else None
        if entry is None:
            continue
        files = [{'path': f'/artifacts/{name}/bin', 'sha256': entry['sha256'], 'what': f'{name} binary'}]
        if entry.get('driver') == 'external':
            files += aeronmd(entry.get('libs'), f'/artifacts/{name}')
        # What /health.build answers: the artifact's source sha
        import core_contracts
        out[slot] = {'files': files, 'build': core_contracts.health_build_expected(entry), 'artifact': name,
                     'aeron_version_of': files[-1]['path'] if len(files) > 1 else None}
    shadow = art.get('shadow') if (m.get('slot_artifacts') or {}).get('shadow0') == 'shadow' else None
    if shadow:          # the replica: the core jar staged as the shadow artifact, on the engines' aeronmd when external
        files = [{'path': '/artifacts/shadow/bin', 'sha256': shadow['sha256'], 'what': 'shadow jar'}]
        if m.get('engine_driver') == 'external':
            files += aeronmd(m.get('engine_libs'), '/artifacts/engine_libs')
        out['shadow0'] = {'files': files, 'build': None, 'aeron_version_of': files[-1]['path'] if len(files) > 1 else None}
    probe = aeronmd(m.get('probe_libs'), '/artifacts/probe')
    if probe:
        out['probe'] = {'files': probe, 'build': None, 'aeron_version_of': probe[0]['path']}
    return out


def audit_check(listing, m, registry=None, swap=None, aeron_version=None, started_only=False, not_started=()):
    """Compare a process listing (live, from ``audit_collect``, or recorded: a host list, the unit-test REDs) with the
    manifest. ``swap``: {slot: (artifact a, artifact b)}, the declared replacement pair accepted during that slot's swap window
    only. A member that is not Running is named; it is a finding unless it is a registered fault target."""
    registry = registry or {}
    expected = audit_expected(m, registry)
    procs = {p['role']: p for p in listing.get('processes', [])}
    targets = registry.get('fault_targets') or {}
    findings, stopped, rows, unstarted = [], [], [], []
    for role, want in expected.items():
        proc = procs.get(role)
        if proc is None and (started_only or role in not_started):
            # A role the step has not started yet (an activation stopped before start_bridges or
            # start_forwarders) is named; a role that ran and stopped, or any foreign process, is still a finding
            # an X run starts only the engine under test (6): a role the scenario never started is named, not a finding
            unstarted.append(role)
            continue
        if proc is None or not proc.get('running'):
            stopped.append({'role': role, 'registered_fault_target': role in targets,
                            'exit_code': (proc or {}).get('exit_code'), 'reason': (targets.get(role) or {}).get('reason')})
            if role not in targets:
                findings.append(f'{role}: stopped and not a registered fault target')
            for f in want['files'] if proc else []:
                got = (proc.get('files') or {}).get(f['path'])
                if got is not None and got != f['sha256']:
                    findings.append(f'{role}: {f["path"]} sha256 {got[:12]} is not the manifest\'s {f["sha256"][:12]} ({f["what"]})')
            continue
        pair = (swap or {}).get(role)
        for f in want['files']:
            got = (proc.get('files') or {}).get(f['path'])
            allowed = {f['sha256']}
            if pair and f['what'].endswith('binary'):
                allowed |= {m['artifacts'][a]['sha256'] for a in pair if m['artifacts'].get(a)}
            if got is None:
                findings.append(f'{role}: {f["path"]} was not read')
            elif got not in allowed:
                findings.append(f'{role}: {f["path"]} sha256 {got[:12]} is not the manifest\'s {f["sha256"][:12]} ({f["what"]})')
        if role in SLOT_ROLES:
            # /health.build is what the expected binary answers (its source sha); during a declared swap window either
            # side of the pair may answer
            import core_contracts
            wanted = {want.get('build')}
            if pair:
                wanted |= {core_contracts.health_build_expected(m['artifacts'][a]) for a in pair if m['artifacts'].get(a)}
            got_build = proc.get('build')
            if got_build not in wanted:
                findings.append(f'{role}: /health.build {str(got_build)[:12]} is not the source sha '
                                f'{str(want.get("build"))[:12]}')
        if aeron_version and want.get('aeron_version_of') and proc.get('aeron_version') != aeron_version:
            findings.append(f'{role}: aeronmd version {proc.get("aeron_version")}, the cut substrate is {aeron_version}')
        rows.append({'role': role, 'ready': proc.get('ready'), 'files': proc.get('files'), 'build': proc.get('build'),
                     'aeron_version': proc.get('aeron_version')})
    for role, proc in procs.items():
        if role not in expected and proc.get('running'):
            retired = role in RETIRED or bool(RETIRED_FILE.search(role))
            findings.append(f'{role}: a process that is not on the manifest' + (' (retired artifact)' if retired else ''))
    for engine in ('me', 'ae'):
        jar = f'/artifacts/{engine}.jar'
        shas = {r: (procs[r].get('files') or {}).get(jar) for r in (f'{engine}{i}' for i in range(3))
                if r in procs and procs[r].get('running')}
        for role, sha in shas.items():
            peers = {s for r, s in shas.items() if r != role}
            if len(peers) == 1 and sha not in peers:
                findings.append(f'{role} differs from its peers ({str(sha)[:12]} vs {str(next(iter(peers)))[:12]})')
    up = {e: sum(1 for i in range(3) if procs.get(f'{e}{i}', {}).get('running') and procs[f'{e}{i}'].get('ready', True)
                 is not False) for e in ('me', 'ae')}
    return {'status': 'REFUSED' if findings else 'OK', 'findings': findings, 'stopped': stopped, 'members_up': up,
            'processes': rows, 'source': listing.get('source'), 'swap': {k: list(v) for k, v in (swap or {}).items()},
            'not_started': unstarted,
            'aeron_version': aeron_version}


def _bind_source(state, dest):
    for mount in state.get('Mounts') or []:
        if mount.get('Destination') == dest:
            return Path(mount['Source'])
    return None


def audit_collect(f):
    """The live listing of a rig fixture (``CoreFixture``): per container, Running, /ready, the sha256 of every expected file read
    inside the container (``docker exec sha256sum``; for a stopped container through its /artifacts bind mount, said so),
    ``/health.build`` of the C++ slots and the Aeron version string of each staged driver library."""
    expected = audit_expected(f.m, f.registry)
    procs = []
    for role, cid in list(f.registry['containers'].items()):
        if role == 'netfilter':
            continue
        row = f.inspect('container', cid)
        running = bool(row['State']['Running'])
        want = expected.get(role, {'files': [], 'build': None, 'aeron_version_of': None})
        out = {'role': role, 'running': running, 'files': {}, 'container_id': cid, 'started_at': row['State']['StartedAt'],
               'exit_code': None if running else row['State']['ExitCode']}
        paths = [x['path'] for x in want['files']]
        if running and paths:
            r = f.execute(role, ['sha256sum', *paths], timeout=60, check=False, accepted=tuple(range(256)))
            for line in (r.stdout or '').splitlines():
                parts = line.split()
                if len(parts) == 2:
                    out['files'][parts[1]] = parts[0]
            out['read'] = 'docker exec sha256sum'
        source = _bind_source(row, '/artifacts')
        if source is not None:
            for path in paths:
                if path not in out['files']:
                    host = source / Path(path).relative_to('/artifacts')
                    if host.is_file():
                        out['files'][path] = sha256_file(host)
                        out['read'] = 'bind mount (container not running)' if not running else out.get('read')
            if want.get('aeron_version_of'):
                lib = (source / Path(want['aeron_version_of']).relative_to('/artifacts')).with_name('libaeron_driver.so')
                found = VERSION_RE.findall(lib.read_bytes()) if lib.is_file() else []
                out['aeron_version'] = found[0].decode() if found else None
        if running:
            try:
                port, path = f.ready_target(role) if role != 'probe' else (None, None)
                if port:
                    out['ready'] = f.http(role, port, path).get('status') == 200
                if role in SLOT_ROLES:            # Every slot, so a binary that answers none is seen
                    body = f.http(role, port, '/health').get('body') or '{}'
                    out['build'] = json.loads(body).get('build')
            except Exception as error:          # recorded, never fatal: the check names the missing value
                out['ready_error'] = str(error)[:200]
        procs.append(out)
    return {'source': 'rig containers (release_cut.audit_collect)', 'run_id': f.run_id, 'processes': procs}


def audit_fixture(f, out=None, swap=None, aeron_version=None, started_only=False, not_started=()):
    """``audit`` on a live fixture: collect, check, and (``out``) write the report: the evidence."""
    report = audit_check(audit_collect(f), f.m, f.registry, swap=swap, aeron_version=aeron_version, started_only=started_only,
                         not_started=not_started)
    if out is not None:
        Path(out).write_text(json.dumps(report, indent=1) + '\n')
    return report


# ------------------------------------------------------------------ the wipe precheck

WIPED = [('me', 'ME state', 'state'), ('me', 'ME journal archive', 'journal'), ('ae', 'AE state', 'state/cluster'),
         ('ae', 'AE archive (money journal)', 'state/archive')]


def _usage(path):
    files = [p for p in Path(path).rglob('*') if p.is_file() or p.is_symlink()]
    return len(files), sum(p.lstat().st_size for p in files)


def precheck(roots, pg_rows=None, aeron_dirs=()):
    """Runbook step 1: every dir the forward order wipes must be empty and the projection database must hold no row.
    ``roots`` are fixture state roots (``<root>/state/<member>``); ``pg_rows`` {table: rows} of the projection database (None =
    not read: refused, never assumed empty); ``aeron_dirs`` the host aeronmd dirs."""
    refusals, wipe = [], []
    for root in map(Path, roots):
        state = root / 'state'
        if not root.is_dir():
            refusals.append(f'{root}: state root not found')
            continue
        if not state.is_dir():
            wipe.append({'label': 'fixture state', 'path': str(state), 'absent': True})    # a fresh root: nothing to wipe
            continue
        for engine in ('me', 'ae'):
            for i in range(3):
                member = state / f'{engine}{i}'
                for e, label, sub in WIPED:
                    if e != engine:
                        continue
                    path = member / sub
                    wipe.append({'label': label, 'path': str(path)})
                    if path.exists():
                        n, size = _usage(path)
                        if n:
                            refusals.append(f'{label} not empty: {path} ({n} file(s), {size} byte(s))')
                log = member / 'state' / 'cluster' / 'recording.log'
                if log.is_file():
                    try:
                        snaps = snapshot_count(log)
                    except ValueError as error:
                        refusals.append(f'{member}: {error}')
                        snaps = 0
                    if snaps:
                        refusals.append(f'{member}: recording.log lists {snaps} snapshot(s); an older bare snapshot '
                                        '(row 51) is unsupported: archive it and wipe')
    wipe.append({'label': 'projection database rows', 'path': 'r01_money'})
    if pg_rows is None:
        refusals.append('projection database not read: the precheck never assumes it empty')
    else:
        for table, rows in sorted(pg_rows.items()):
            if rows:
                refusals.append(f'projection database holds {rows} row(s) in {table}')
    for d in map(Path, aeron_dirs):
        wipe.append({'label': 'host aeronmd dir', 'path': str(d)})
        if d.exists() and any(d.iterdir()):
            refusals.append(f'host aeronmd dir not empty: {d}')
    return {'status': 'REFUSED' if refusals else 'CLEAN', 'refusals': refusals, 'wipe_list': wipe}


# ------------------------------------------------------------------ the activation record

ADMIN_RESULTS = {0: 'ACCEPTED', 1: 'DUPLICATE', 2: 'REJECTED', 3: 'ADOPTED', 4: 'STALE'}
CONFIG_OK = {'ACCEPTED', 'DUPLICATE', 'ADOPTED'}
# The genesis record: every genesis run takes one CoreConfig, configVersion 1 ADOPTed at behaviour 5 (the only behaviour
# the core runs; cluster-tools ct-genesis and ItCoreDriver send it). A later version is never a genesis invariant.
GENESIS_LADDER = (1,)
ME_JOURNAL_SCHEMA = Path(__file__).resolve().parent / 'schemas' / 'me-journal-schema-4.xml'
SOURCES = {'me_genesis_id': 'ME journal record 5 (JournalProbe dump)',
           'core_genesis_id': 'AE log recordings, CoreConfig frames (release_cut.genesis_reader)',
           'core_bound_epoch': 'money-dump meEpoch (CoreProbe)'}
STATUS_ORDER = ['OK', 'INCOMPLETE', 'ABORTED', 'REFUSED']
DOWNGRADE_BOUNDARY = ('after this record no ME behaviour other than 2, no core behaviour other than 5, no pre-cut jar, no older core jar and no tag member may run on this state; '
                      'row 04 refused by measurement, rows 02, 11, 41, 52 unsupported, not measured, '
                      'guarded (test_release_cut GuardedRowRedTest, AuditTest.test_guarded_rows_name_the_foreign_member)')


class _Record:
    def __init__(self):
        self.status, self.refusals = 'OK', []

    def say(self, status, text):
        self.refusals.append(text)
        if STATUS_ORDER.index(status) > STATUS_ORDER.index(self.status):
            self.status = status


def _jsonl(path, rec):
    path = Path(path)
    if not path.is_file():
        rec.say('REFUSED', f'run evidence missing: {path}')
        return []
    rows = []
    for line in path.read_text().splitlines():
        if line.strip():
            try:
                rows.append(json.loads(line))
            except ValueError:
                continue
    return rows


def _decode_record5(lines, schema):
    """The first record 5 of a JournalProbe dump, decoded by the pinned ME journal schema: a frame of another schema
    version is refused (``{'error': ...}``), never read with this version's layout."""
    import sbe_layout
    for line in lines:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if row.get('kind') != 'frame':
            continue
        data = bytes.fromhex(row['hex'])
        import struct
        _, template, schema_id, _ = struct.unpack_from('<HHHH', data, 0)
        if template == 5:
            try:
                _, values = schema.decode(data)
            except sbe_layout.SchemaError as error:
                return {'error': str(error)}
            return {'journal_seq': values['journalSeq'], 'me_epoch': values['meEpoch'], 'behavior_version': values['behaviorVersion'],
                    'ledger_capacity': values['ledgerCapacity'], 'max_wire_version': values['maxWireVersion'],
                    'decision': values['decision'], 'position': row.get('position'), 'source': row.get('source')}
    return None


def check_record(record):
    """Structural rules of a record: three values from three sources, never one value read twice. The
    sources are the files actually read (JournalProbe dump outputs, AE .rec segments, core-requests.jsonl); a value without a
    file, or two values read from one file, is refused."""
    out = []
    src = record.get('sources') or {}
    if src.get('core_genesis_id') == src.get('me_genesis_id'):
        out.append(f'core genesisId and ME genesisId read from one source ({src.get("me_genesis_id")})')
    if src.get('core_bound_epoch') in (src.get('me_genesis_id'), src.get('core_genesis_id')):
        out.append(f'core bound epoch read from the source of a genesisId ({src.get("core_bound_epoch")})')
    files = src.get('files')
    if files is not None:
        keys = ('me_genesis_id', 'core_genesis_id', 'core_bound_epoch')
        for i, a in enumerate(keys):
            for b in keys[i + 1:]:
                shared = set(files.get(a) or []) & set(files.get(b) or [])
                if shared:
                    out.append(f'{a} and {b} read from one file: {sorted(shared)}')
    return out


INVARIANTS = (('me', 'record5', 'behavior_version'), ('me', 'record5', 'max_wire_version'), ('me', 'record5', 'journal_seq'),
              ('me', 'record5', 'decision'))


def check_record_set(records):
    """Activation step 7: a genesisId that repeats across genesis runs is a refused record; the invariant fields
    (behaviour 2, maxWireVersion 15, journalSeq 1 FRESH, the genesis CoreConfig 1 acceptance, the gate transition) are equal.
    A CoreConfig past the genesis record stays out of the comparison."""
    seen, out = {}, []
    records = [r for r in records if r.get('record_kind', 'final') == 'final']
    for i, record in enumerate(records):
        gid = (record.get('me') or {}).get('genesisId')
        if gid is None:
            continue
        if gid in seen:
            out.append(f'genesisId {gid} repeats across genesis runs (records {seen[gid]} and {i})')
        seen.setdefault(gid, i)
    def value(record, path):
        for key in path:
            record = (record or {}).get(key) if isinstance(record, dict) else None
        return record
    for path in INVARIANTS:
        values = {json.dumps(value(r, path)) for r in records}
        if len(values) > 1:
            out.append(f'invariant {".".join(path)} differs across records: {sorted(values)}')
    accepted = {json.dumps(sorted({v for v, res in ((r.get('core') or {}).get('config_sequence') or [])
                                   if res in CONFIG_OK and v in GENESIS_LADDER})) for r in records}
    if len(accepted) > 1:
        out.append(f'invariant CoreConfig acceptance differs across records: {sorted(accepted)}')
    gates = {json.dumps([g[:2] for g in (r.get('gate') or [])][:1] + ([['OPEN', 'ADMIN']] if any(g[:2] == ['OPEN', 'ADMIN']
             for g in (r.get('gate') or [])) else [])) for r in records}
    if len(gates) > 1:
        out.append(f'invariant gate transition differs across records: {sorted(gates)}')
    return out


def _lives(owner, scope):
    """The lives of a run whose ``scope`` (me | core) genesis started (``owner.lives``), sorted; [1] before any record."""
    lives = owner.get('lives') or {}
    found = sorted(int(n) for n, rec in lives.items() if scope in (rec or {}))
    return found or [1]


def _life_window(owner, life, scope, key, rec):
    """The rows of ``key`` (commands | core_requests) that belong to ``life`` for ``scope``:
    [the row count recorded when that life's regenesis(scope) began, the next life's count). Life 1 starts at row 0; a later
    life, or a next life, without its recorded boundary is refused (a precondition, never all rows)."""
    lives = owner.get('lives') or {}

    def start(n):
        if n == 1:
            return 0
        bound = (((lives.get(str(n)) or {}).get('evidence_from') or {}).get(scope) or {}).get(key)
        if bound is None:
            rec.say('REFUSED', f'life {n} has no {scope} evidence boundary ({key}): its rows cannot be told from life {n - 1}\'s')
        return bound
    lo = start(life)
    hi = start(life + 1) if life + 1 in _lives(owner, scope) else None
    return (lo or 0), hi


def _rows_in(rows, window):
    lo, hi = window
    return list(enumerate(rows))[lo:hi]


def activation_record(run_dir, journal_schema=None, state_root=None, audit=None, cut=None, life=1, record_kind='final'):
    """``rc2-activation-record.json`` of one genesis, from the run's evidence only (what happened, never what was sent):
    record 5 from the JournalProbe dumps, the core genesisId from the AE log recordings, the bound epoch from money-dump, the
    CoreConfig acknowledgements from the genesis driver's and the probe's outputs, the gate from the tap rows, the phases from
    the fixture registry, the audit report and ``members_up``. Status OK / INCOMPLETE / ABORTED or REFUSED (the
    evidence is inconsistent or missing: no record can be issued)."""
    import sbe_layout
    run = Path(run_dir)
    rec = _Record()
    if record_kind not in ('final', 'intermediate'):
        raise ValueError('record_kind is final or intermediate')
    # rc2-cut-4: a pre-recovery record is intermediate (it shares the run's genesisId by design); activation step 7 reads finals only
    out = {'schema': 'rc2-activation-record/1', 'record_kind': record_kind, 'run_dir': str(run), 'life': life,
           'sources': dict(SOURCES),
           'downgrade_boundary': DOWNGRADE_BOUNDARY}
    manifest_path = run / 'manifest.json'
    if state_root is None:
        result = run / 'result.json'
        if result.is_file():
            state_root = json.loads(result.read_text()).get('state_root')
        if state_root is None and manifest_path.is_file():
            # A run whose result.json carries no state_root: the manifest names it
            state_root = json.loads(manifest_path.read_text()).get('state_root')
        if state_root is None:
            rec.say('REFUSED', f'run evidence missing: {result} (state_root)')
    if not manifest_path.is_file():
        rec.say('REFUSED', f'run evidence missing: {manifest_path}')
        m = {}
    else:
        m = json.loads(manifest_path.read_text())
        out['manifest_sha256'] = sha256_file(manifest_path)
    out['cut_id'] = (cut or {}).get('cut_id') or m.get('cut_id')
    if state_root is None:
        out.update(status=rec.status, refusals=rec.refusals)
        return out
    root = Path(state_root)
    owner_path = root / 'owner.json'
    owner = json.loads(owner_path.read_text()) if owner_path.is_file() else None
    if owner is None:
        rec.say('REFUSED', f'run evidence missing: {owner_path}')
        owner = {}
    commands = _jsonl(root / 'commands.jsonl', rec)
    requests = _jsonl(root / 'core-requests.jsonl', rec)
    if audit is None:
        audit_path = run / ('audit.json' if life == 1 else f'audit-life{life}.json')      # Each life's own
        if audit_path.is_file():
            audit = json.loads(audit_path.read_text())
        else:
            rec.say('REFUSED', f'run evidence missing: {audit_path}')
    # ---- ME record 5 (JournalProbe dumps: the first successful dump of each member)
    schema = sbe_layout.load(journal_schema or ME_JOURNAL_SCHEMA)
    record5, me_files = {}, []
    me_commands = [c for _, c in _rows_in(commands, _life_window(owner, life, 'me', 'commands', rec))]
    core_window_commands = [c for _, c in _rows_in(commands, _life_window(owner, life, 'core', 'commands', rec))]
    requests = [r for _, r in _rows_in(requests, _life_window(owner, life, 'core', 'core_requests', rec))]
    genesis = owner.get('genesis') or {}
    if int(genesis.get('life') or 1) != life:
        # An earlier life's genesis block, kept by regenesis('core') under lives[n].records
        genesis = ((((owner.get('lives') or {}).get(str(life)) or {}).get('records') or {}).get('genesis')) or {}
        if not genesis:
            rec.say('REFUSED', f'run evidence missing: the genesis record of life {life} (owner.lives.{life}.records.genesis)')
    for c in me_commands:
        argv = ' '.join(c.get('argv', []))
        hit = re.search(r'JournalProbe dump .*source=(me[0-2])', argv)
        if not hit or c.get('exit_code') != 0 or hit.group(1) in record5:
            continue
        log = Path(c['output'])
        if not log.is_file():
            rec.say('REFUSED', f'run evidence missing: {log}')
            continue
        r5 = _decode_record5(log.read_text().splitlines(), schema)
        if r5 is not None and 'error' in r5:
            rec.say('REFUSED', f'ME record 5 on {hit.group(1)}: {r5["error"]}')
            continue
        if r5 is not None:
            record5[hit.group(1)] = r5
            me_files.append(str(log))
    me = {'members': sorted(record5)}
    if not record5:
        rec.say('INCOMPLETE', 'ME record 5 not dumped by any member')
        me_gid = None
    else:
        epochs = {r['me_epoch'] for r in record5.values()}
        if len(epochs) != 1:
            rec.say('REFUSED', f'ME record 5 meEpoch differs across members: {sorted(epochs)}')
        first = record5[sorted(record5)[0]]
        me_gid = first['me_epoch']
        me['record5'] = {k: first[k] for k in ('journal_seq', 'behavior_version', 'ledger_capacity', 'max_wire_version', 'decision')}
        want_capacity = genesis.get('ledger_capacity')
        for member, r in sorted(record5.items()):
            for field, key in (('behavior_version', 'behaviorVersion'), ('max_wire_version', 'maxWireVersion')):
                want = GENESIS_RECORD['me'][key]
                if r[field] != want:
                    rec.say('REFUSED', f'ME record 5 on {member}: {key} {r[field]}, the activation needs {want}')
            if r['journal_seq'] != 1 or r['decision'] != 'FRESH':
                rec.say('REFUSED', f'ME record 5 on {member}: journalSeq {r["journal_seq"]} decision {r["decision"]}, want 1 FRESH')
            if want_capacity is not None and r['ledger_capacity'] != want_capacity:
                rec.say('REFUSED', f'ME record 5 on {member}: commandLedgerCapacity {r["ledger_capacity"]} != the plan\'s '
                                   f'{want_capacity}')
    me['genesisId'] = me_gid
    out['me'] = me
    derivation = genesis.get('derivation')
    import core_contracts
    if not derivation and core_contracts.cut_derived(m.get('manifest_kind')):
        rec.say('REFUSED', 'genesisId derivation missing: an s17 run derives its genesisId from its run_id')
    if derivation:
        import core_contracts
        derived = int(core_contracts.derive_genesis_id(derivation.get('run_id'), life), 16)
        out['genesis_id_derivation'] = dict(derivation, derived=derived, equal=me_gid == derived)
        if derivation.get('run_id') != m.get('run_id'):
            rec.say('REFUSED', f'genesisId derivation: the run_id {derivation.get("run_id")} is not the run\'s {m.get("run_id")}')
        if me_gid is not None and me_gid != derived:
            rec.say('REFUSED', f'ME genesisId {me_gid} != the id derived from run_id {derivation.get("run_id")} ({derived})')
    # ---- CoreConfig acknowledgements in time order: the probe's core-config verbs (at_ns) and the genesis driver's first run
    acks, driver_exit = [], None
    for r in requests:
        if r.get('verb') == 'core-config':
            for reply in ((r.get('reply') or {}).get('replies') or []):
                if reply.get('t') == 'AdminAck' and reply.get('ref') == CORE_CONFIG_TEMPLATE:
                    acks.append((r.get('at_ns') or 0, int((r.get('args') or {}).get('version', reply.get('configVersion', 0))),
                                 reply['result']))
    for c in core_window_commands:
        if re.search(r'\bItCoreDriver genesis\b', ' '.join(c.get('argv', []))):
            log = Path(c['output'])
            text = log.read_text() if log.is_file() else ''
            stamp = log.stat().st_mtime_ns if log.is_file() else 0
            for k, (v, code) in enumerate(re.findall(r'CoreConfig (\d) result (\d+)', text)):
                acks.append((stamp + k, int(v), ADMIN_RESULTS.get(int(code), str(code))))
            driver_exit = c.get('exit_code')
            break
    acks.sort(key=lambda a: a[0])
    sequence = [[v, result] for _, v, result in acks]
    # ---- core genesisId: the CoreConfig 1 frame of each AE member's log recording that its ACCEPTED/ADOPTED
    # AdminAck answered (the i-th frame of a version pairs with the i-th ack of that version); a refused frame never wins
    core = {}
    ae_jar = ((m.get('artifacts') or {}).get('ae') or {}).get('path')
    reader = None
    captured = (((owner.get('lives') or {}).get(str(life)) or {}).get('core_genesis_reader')) or None
    if captured:
        # An earlier life's AE was wiped by regenesis('core'); its reader output was saved just before the wipe
        path = Path(captured.get('path') or '')
        if not path.is_file() or sha256_file(path) != captured.get('sha256'):
            rec.say('REFUSED', f'run evidence missing or changed: the life {life} core genesis reader capture {path}')
            reader = {'status': 'not observable', 'genesis_id': None, 'error': 'capture missing', 'members': {}}
        else:
            reader = json.loads(path.read_text())
    elif life != max(_lives(owner, 'core')):
        rec.say('REFUSED', f'core genesisId of life {life} was not captured before the AE wipe of life {life + 1}')
        reader = {'status': 'not observable', 'genesis_id': None, 'error': 'not captured', 'members': {}}
    elif ae_jar and Path(ae_jar).is_file():
        try:
            reader = genesis_reader(root, load_money_schema(ae_jar))
        except (ValueError, OSError) as error:
            reader = {'status': 'not observable', 'genesis_id': None, 'error': str(error), 'members': {}}
    else:
        reader = {'status': 'not observable', 'genesis_id': None, 'error': f'AE jar not readable: {ae_jar}', 'members': {}}
    applied, core_files = {}, set()
    for member, row in (reader.get('members') or {}).items():
        seen = {}
        for frame in row.get('frames') or []:
            v = frame.get('configVersion')
            i = seen[v] = seen.get(v, -1) + 1
            same = [a for a in acks if a[1] == v]
            if v == 1 and i < len(same) and same[i][2] in ('ACCEPTED', 'ADOPTED') and member not in applied:
                applied[member] = frame.get('genesisId')
                core_files.add(frame.get('path'))
    values = set(applied.values())
    core['genesis_reader'] = {k: reader.get(k) for k in ('status', 'genesis_id', 'equal', 'other_ids_in_log', 'error') if k in reader}
    core['applied'] = applied
    # rc2-cut-4 (X-A4): the members that hold the applied CoreConfig are read; a member that has not applied it yet (a late
    # joiner still catching up) is named, never a disagreement; two different applied ids refuse; a majority must hold it
    core['read_from'] = sorted(applied)
    core['not_applied'] = sorted(set(AE_MEMBERS) - set(applied))
    core_gid = values.pop() if len(values) == 1 and len(applied) * 2 > len(AE_MEMBERS) else None
    core['genesisId'] = core_gid if core_gid is not None else 'not observable'
    if core_gid is None:
        if len(values) > 1:
            rec.say('REFUSED', f'core genesisId differs across AE members: {applied}')
        else:
            rec.say('INCOMPLETE', f'core genesisId not observable (the applied CoreConfig 1 on {sorted(applied)}, a majority of '
                                  f'{list(AE_MEMBERS)} needed; reader {reader.get("status")})')
    elif me_gid is not None and core_gid != me_gid:
        rec.say('REFUSED', f'core genesisId {core_gid} != ME genesisId {me_gid}')
    core['config_sequence'] = sequence
    core['driver_exit'] = driver_exit
    accepted = {v for v, result in sequence if result in CONFIG_OK}
    refused = [[v, result] for v, result in sequence if result not in CONFIG_OK]
    for v in GENESIS_LADDER:
        if v not in accepted:
            status = 'ABORTED' if refused or (driver_exit not in (None, 0)) else 'INCOMPLETE'
            rec.say(status, f'CoreConfig {v} not accepted' + (f' (refused: {refused})' if refused else ''))
    # ---- bound epoch and cursor (money-dump)
    bound = next((r['reply'] for r in requests if r.get('verb') == 'money-dump' and (r.get('reply') or {}).get('meEpoch')), None)
    if bound is None:
        rec.say('INCOMPLETE', 'the core never bound an ME epoch (money-dump meEpoch 0)')
        core['bound_epoch'] = None
    else:
        core['bound_epoch'], core['feed_cursor'] = bound['meEpoch'], bound.get('lastAppliedJournalSeq')
        if me_gid is not None and bound['meEpoch'] != me_gid:
            rec.say('REFUSED', f'core bound epoch {bound["meEpoch"]} != ME record 5 meEpoch {me_gid}')
    out['sources']['core_genesis_id'] = ('AE log recordings: the CoreConfig 1 frame paired with its accepted AdminAck (sequenced '
                                         'CoreConfig ingress; the snapshot CORE_CONFIG section is not read)')
    out['sources']['files'] = {'me_genesis_id': sorted(me_files), 'core_genesis_id': sorted(p for p in core_files if p),
                               'core_bound_epoch': [str(root / 'core-requests.jsonl')] if bound is not None else []}
    out['core'] = core
    # ---- gate (the tap's GLOBAL admission rows)
    tap = ((owner.get('lives') or {}).get(str(life)) or {}).get('tap') or owner.get('tap') or {}
    tap_path = Path(tap['path']) if tap.get('path') else root / 'state' / 'probe' / f'tap-life{life}.jsonl'
    gate = []
    for row in _jsonl(tap_path, rec):
        if row.get('tap') == 'admission' and (row.get('row') or {}).get('market') == 0:
            g = [row['row']['state'], row['row']['reason'], row['row'].get('log_position')]
            if not gate or gate[-1][:2] != g[:2]:
                gate.append(g + [row['row'].get('at_us')])
    out['gate'] = [g[:3] for g in gate]
    opened = next((g for g in gate if g[:2] == ['OPEN', 'ADMIN']), None)
    if not gate or gate[0][:2] != ['SUSPENDED', 'GENESIS']:
        rec.say('INCOMPLETE', f'the gate rows do not start at [SUSPENDED, GENESIS]: {out["gate"][:2]}')
    if opened is None:
        rec.say('INCOMPLETE', 'the gate never reached [OPEN, ADMIN]')
    # ---- phases and the forwarders after the open
    boot = owner.get('boot') or {}
    phases = (boot.get('phases') or {}) if life == 1 else ((((boot.get('lives') or {}).get(str(life)) or {}).get('phases')) or {})
    out['phases'] = phases
    try:
        from core_fixture import check_genesis_order, GENESIS_PHASES, LIFE2_CORE_PHASES
        check_genesis_order(phases, expected=GENESIS_PHASES if life == 1 else LIFE2_CORE_PHASES)
    except Exception as error:
        rec.say('INCOMPLETE' if 'missing' in str(error) else 'REFUSED', f'phase order: {error}')
    if opened is not None and phases.get('forwarders_ready_ns') and opened[3] is not None \
            and phases['forwarders_ready_ns'] < opened[3] * 1_000:
        rec.say('REFUSED', 'forwarders ready before the gate opened (the fixture order starts them last, CF:46-47)')
    # ---- audit and members_up
    if audit is not None:
        out['audit'] = {k: audit.get(k) for k in ('status', 'findings', 'stopped', 'members_up')}
        if audit.get('status') != 'OK':
            rec.say('REFUSED', f'audit {audit.get("status")}: {audit.get("findings")}')
        up = audit.get('members_up') or {}
        out['members_up'] = up
        for engine in ('me', 'ae'):
            n = up.get(engine)
            named = [s['role'] for s in audit.get('stopped') or [] if s['role'].startswith(engine)]
            if n is None:
                rec.say('REFUSED', f'members_up {engine} missing from the audit')
            elif n < 3 and len(named) < 3 - n:
                rec.say('REFUSED', f'members_up {engine} {n}/3 but the audit names no stopped {engine} member')
    for text in check_record(out):
        rec.say('REFUSED', text)
    out.update(status=rec.status, refusals=rec.refusals)
    return out


def write_activation_record(run_dir, out=None, **kw):
    record = activation_record(run_dir, **kw)
    path = Path(out) if out else Path(run_dir) / 'rc2-activation-record.json'
    path.write_text(json.dumps(record, indent=1) + '\n')
    return record, path


def record_name(life):
    return 'rc2-activation-record.json' if life == 1 else f'rc2-activation-record-life{life}.json'


def write_activation_records(run_dir, state_root=None, **kw):
    """One final record per core life of the run (A04 regenesis has two, with two genesisIds
    by design), ``rc2-activation-record.json`` for life 1 and ``rc2-activation-record-life<n>.json`` after it; each is read
    from its own life's evidence. Returns [(record, path)]."""
    run = Path(run_dir)
    root = state_root
    if root is None and (run / 'result.json').is_file():
        root = json.loads((run / 'result.json').read_text()).get('state_root')
    owner_path = Path(root) / 'owner.json' if root else None
    owner = json.loads(owner_path.read_text()) if owner_path and owner_path.is_file() else {}
    out = []
    for life in _lives(owner, 'core'):
        out.append(write_activation_record(run, run / record_name(life), state_root=state_root, life=life, **kw))
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    sub = parser.add_subparsers(dest='cmd', required=True)
    c = sub.add_parser('check')
    c.add_argument('manifest', type=Path)
    c.add_argument('--cut', type=Path)
    c.add_argument('--class', dest='cls', choices=CLASSES)
    r = sub.add_parser('record-builds')
    r.add_argument('out', type=Path)
    r.add_argument('spec', nargs='+')
    a = sub.add_parser('audit', help='a live fixture state root (owner.json) or a recorded listing JSON, against --manifest')
    a.add_argument('target', type=Path)
    a.add_argument('--manifest', type=Path, required=True)
    a.add_argument('--cut', type=Path)
    a.add_argument('--swap', action='append', default=[], help='SLOT=ARTIFACT_A,ARTIFACT_B (the declared replacement pair)')
    a.add_argument('--out', type=Path)
    p = sub.add_parser('precheck', help='runbook step 1: the dirs the forward order wipes must be empty')
    p.add_argument('roots', type=Path, nargs='+')
    p.add_argument('--manifest', type=Path)
    p.add_argument('--pg-rows', type=Path, help='{table: rows} of the projection database (JSON); without it the precheck refuses')
    p.add_argument('--aeron-dir', type=Path, action='append', default=[])
    ar = sub.add_parser('activation-record', help='rc2-activation-record.json of a genesis run dir')
    ar.add_argument('run_dir', type=Path)
    ar.add_argument('--journal-schema', type=Path)
    ar.add_argument('--audit', type=Path)
    ar.add_argument('--out', type=Path)
    rs = sub.add_parser('activation-records', help='activation step 7: a set of records (files or dirs holding '
                        'rc2-activation-record.json): no repeated genesisId, equal invariant fields, every record OK')
    rs.add_argument('records', type=Path, nargs='+')
    g = sub.add_parser('genesis-ids', help='the CoreConfig genesisId recorded in each AE member log')
    g.add_argument('state_root', type=Path)
    g.add_argument('--schema', type=Path, required=True, help='money schema XML or the AE jar')
    args = parser.parse_args(argv)
    if args.cmd == 'record-builds':
        record_builds(args.out, args.spec)
        print(args.out)
        return 0
    if args.cmd == 'audit':
        m = json.loads(args.manifest.read_text())
        cut = json.loads(args.cut.read_text()) if args.cut else None
        version = ((cut or {}).get('substrate') or {}).get('aeron', {}).get('host_aeronmd')
        swap = {}
        for spec in args.swap:
            slot, _, pair = spec.partition('=')
            swap[slot] = tuple(pair.split(','))
        if args.target.is_dir():
            from core_fixture import CoreFixture
            f = CoreFixture(args.manifest, attach=True)
            report = audit_check(audit_collect(f), m, f.registry, swap=swap, aeron_version=version)
        else:
            report = audit_check(json.loads(args.target.read_text()), m, swap=swap, aeron_version=version)
        text = json.dumps(report, indent=1)
        if args.out:
            args.out.write_text(text + '\n')
        print(text)
        return 0 if report['status'] == 'OK' else 1
    if args.cmd == 'precheck':
        rows = json.loads(args.pg_rows.read_text()) if args.pg_rows else None
        report = precheck(args.roots, pg_rows=rows, aeron_dirs=args.aeron_dir)
        print(json.dumps(report, indent=1))
        return 0 if report['status'] == 'CLEAN' else 1
    if args.cmd == 'activation-record':
        audit = json.loads(args.audit.read_text()) if args.audit else None
        record, path = write_activation_record(args.run_dir, args.out, journal_schema=args.journal_schema, audit=audit)
        print(json.dumps({'status': record['status'], 'refusals': record['refusals'], 'record': str(path)}, indent=1))
        return 0 if record['status'] == 'OK' else 1
    if args.cmd == 'activation-records':
        found = []
        for p in args.records:
            found += sorted(p.rglob('rc2-activation-record*.json')) if p.is_dir() else [p]
        loaded = [(p, json.loads(p.read_text())) for p in found]
        paths = [p for p, r in loaded if r.get('record_kind', 'final') == 'final']
        skipped = [str(p) for p, r in loaded if r.get('record_kind', 'final') != 'final']
        records = [r for p, r in loaded if r.get('record_kind', 'final') == 'final']
        refusals = check_record_set(records) + [f'{p}: status {r.get("status")}' for p, r in zip(paths, records)
                                                if r.get('status') != 'OK']
        print(json.dumps({'records': [str(p) for p in paths], 'skipped_intermediate': skipped, 'refusals': refusals},
                         indent=1))
        return 1 if refusals or not records else 0
    if args.cmd == 'genesis-ids':
        out = genesis_reader(args.state_root, args.schema)
        print(json.dumps(out, indent=1, default=str))
        return 0 if out['status'] == 'observed' else 1
    manifest = json.loads(args.manifest.read_text())
    cut = json.loads(args.cut.read_text()) if args.cut else None
    cut_sha256 = sha256_file(args.cut) if args.cut else None
    findings = check(manifest, cut, args.cls, cut_sha256=cut_sha256)
    for rule, text in findings.items:
        print(f'{rule} {text}')
    if findings.items:
        print(f'REFUSED {args.manifest.name}: ' + ', '.join(findings.by_rule()))
        return 1
    print(f'ACCEPTED {args.manifest.name}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
