# SPDX-License-Identifier: Apache-2.0
"""The cut checker. One RED per rule K1-K12, each refused with its rule and accepted with
that rule switched off (the rules seam); the K4 exemption refused in a product kind; the guarded-row REDs (rows 02, 11, 22,
24, 26, 41, 52); a passing cut. No Docker, no real artifact: every jar and binary is a small file in a temp tree."""
import contextlib
import copy
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import zipfile

import release_cut

SHAS = {'core': 'a' * 40, 'match': 'b' * 40, 'cluster-kit': 'c' * 40, 'cluster-tools': 'd' * 40, 'tools': 'e' * 40,
        'gateway': 'f' * 40}
TAG = {'match': '1' * 40, 'core': '2' * 40}
CLUSTER, PROJECTOR = 'core-cluster.jar', 'core-projector.jar'      # the core jars of a current (rc2-cut/2) cut
OLD_SCHEMA = 'rc2-cut/1'        # cuts written before the rename: repo key assets, assets-* jars
SCHEMA_TEXT = {'money': b'<money v7/>', 'order': b'<order v12/>', 'me_journal': b'<journal v1/>'}
OLD_SCHEMA_TEXT = {'money': b'<money v4/>', 'order': b'<order v7/>'}
KIT_PIN = '0.1.12-runtime.20261104.rc2s17w12.g43847fb'
REGISTRY = b'# ids\n1 com.match.infrastructure.generated match:order-schema.xml\n'


def h(data):
    return hashlib.sha256(data).hexdigest()


SCHEMAS = {k: h(v) for k, v in SCHEMA_TEXT.items()}


def jar_bytes(members):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as z:
        for name, data in sorted(members.items()):
            z.writestr(zipfile.ZipInfo(name, (2026, 11, 1, 0, 0, 0)), data)
    return buf.getvalue()


# K8: the consensus module classes of the official Aeron (1) and of the copy (2)
MEMBER_CLASSES = {n: {'io/aeron/cluster/' + c + '.class': b'%d %s' % (n, c.encode()) for c in ('ConsensusModuleAgent', 'Election')}
                  for n in (1, 2)}
MEMBER_AERON = b'# test\n' + b''.join(f'{n} {h(data)} {cls}\n'.encode()
                                      for n, classes in MEMBER_CLASSES.items() for cls, data in classes.items())


def engine_jar(name, kit=KIT_PIN, schema_text=SCHEMA_TEXT, marker=b'', aeron='1.53.1', member=MEMBER_CLASSES[2]):
    members = {'MANIFEST': b'jar ' + name.encode() + marker, **member}
    if aeron is not None:                                  # K8 reads the version the jar carries
        members[release_cut.AERON_VERSION_CLASS] = b'\xca\xfe\x01\x00\x06' + aeron.encode() + b'\x01'
    spec = {**release_cut.product(OLD_SCHEMA), **release_cut.PRODUCT}[name]
    for schema, member in spec['schemas'].items():
        if schema in schema_text:
            members[member] = schema_text[schema]
    if kit is not None:
        members[release_cut.KIT_POM] = f'groupId=com.openexchange\nversion={kit}\n'.encode()
    return jar_bytes(members)


class World:
    """A cut with every product artifact, its build record (two builds of each jar) and the harness."""

    def __init__(self, root, schema=release_cut.SCHEMA):
        self.root = Path(root)
        self.record = {}
        art = {}
        lay = release_cut.layout(schema)
        shas = {**{k: v for k, v in SHAS.items() if k not in ('core', 'gateway')}, lay['repo']: SHAS['core']}
        if lay.get('gateway'):
            shas['gateway'] = SHAS['gateway']
        for name in ('match-cluster.jar', lay['cluster'], lay['projector']):
            data = engine_jar(name)
            repo = release_cut.product(schema)[name]['repo']
            p = self.put('artifacts/' + name, data)
            self.build(name, repo, shas[repo], data, 2)
            art[name] = self.entry(p, shas[repo], 'rebuild-equal')
        ct = SHAS['cluster-tools']
        for name, schemas in (('ct-forwarder', ('money', 'order')), ('ct-bridge', ('money', 'me_journal'))):
            data = b'ELF ' + name.encode() + b' ' + ct.encode() + b' ' + b' '.join(SCHEMAS[s].encode() for s in schemas)
            p = self.put('artifacts/' + name, data)
            self.build(name, 'cluster-tools', ct, data, 1)
            art[name] = self.entry(p, ct, 'binary-build-info')
        if lay.get('gateway'):
            for name in ('oe-gateway', 'oe-stream') + (('oe-projector',) if lay.get('projector_binary') else ()):
                data = b'ELF ' + name.encode() + b' ' + SHAS['gateway'].encode() + b' ' + SCHEMAS['money'].encode()
                p = self.put('artifacts/' + name, data)
                self.build(name, 'gateway', SHAS['gateway'], data, 1)
                art[name] = self.entry(p, SHAS['gateway'], 'binary-build-info')
        # rc2-cut/5: the market-data service, the genesis tool (C++, stamped, carrying their schema identities) and the
        # simulator (Go, two byte-equal builds carrying the tools commit)
        for flag, name, repo in (('marketdata', 'oe-marketdata', 'gateway'), ('genesis_tool', 'ct-genesis', 'cluster-tools')):
            if lay.get(flag):
                spec = release_cut.product(schema)[name]
                data = (b'ELF ' + name.encode() + b' ' + SHAS[repo].encode() + b' '
                        + b' '.join(SCHEMAS[s].encode() for s in spec['schemas']))
                p = self.put('artifacts/' + name, data)
                self.build(name, repo, SHAS[repo], data, 1)
                art[name] = self.entry(p, SHAS[repo], 'binary-build-info')
        if lay.get('simulator'):
            data = b'ELF go market-sim ' + SHAS['tools'].encode()
            p = self.put('artifacts/market-sim', data)
            self.build('market-sim', 'tools', SHAS['tools'], data, 2)
            art['market-sim'] = self.entry(p, SHAS['tools'], 'rebuild-equal')
        for name in ('aeronmd', 'libaeron_driver.so', 'libaeron.so'):
            data = b'ELF ' + name.encode() + b' aeron 1.53.1'
            p = self.put('artifacts/' + name, data)
            self.build(name, 'cluster-tools', ct, data, 1)
            art[name] = self.entry(p, ct, 'binary-build-info')
        kit = jar_bytes({'kit': b'kit'})
        kp = self.put('artifacts/cluster-kit.jar', kit)
        self.build('cluster-kit.jar', 'cluster-kit', SHAS['cluster-kit'], kit, 2)
        harness = {}
        for key, mode in (('core_probe', 'embedded'), ('journal_probe', 'embedded'), ('t1_me_driver', 'external'),
                          ('t1_core_driver', 'external')):
            p = self.put('harness/' + key, key.encode()); src = self.put('harness/' + key + '.java', b'src ' + key.encode())
            harness[key] = {'path': str(p), 'sha256': h(key.encode()), 'kind': 'harness', 'driver_mode': mode,
                            'source_path': str(src), 'source_sha256': h(src.read_bytes())}
        for key in ('probe_aeronmd', 'probe_libaeron_driver.so', 'probe_libaeron.so'):
            p = self.put('harness/' + key, b'old probe ' + key.encode())
            harness[key] = {'path': str(p), 'sha256': h(p.read_bytes()), 'kind': 'harness', 'driver_mode': 'external'}
        self.ct_lock = None
        self.interfaces = {'match': {'match-behaviour': [2, 2], 'order-wire': [15, 15]},       # K6: what the engines state
                           'core': {'core-behaviour': [5, 5], 'money-wire': [15, 15]}}
        self.member_aeron = {'match': MEMBER_AERON, 'core': MEMBER_AERON}
        self.me_journal = release_cut.ME_JOURNAL_SCHEMA.read_bytes()
        self.registry = {k: REGISTRY for k in release_cut.SBE_SCHEMA_ID_REPOS}     # K12: one copy per registry repo
        patches = []
        if lay.get('aeron_patches'):
            # the cluster-tools lock's Aeron patch file, as the cut's driver build applied it (the git seam serves the lock)
            data = b'--- a/driver.c\n+++ b/driver.c\n'
            p = self.put('ct-src/third_party/aeron-patches/0001-fix.patch', data)
            patches = [{'lock_path': 'third_party/aeron-patches/0001-fix.patch', 'path': str(p), 'sha256': h(data)}]
            self.ct_lock = json.dumps({'aeron_patches': [{'path': x['lock_path'], 'sha256': x['sha256']} for x in patches]}).encode()
        self.write_record()
        self.m = {
            'schema': schema, 'class': 'product', 'cut_id': 'rc2-cut-1', 'created': '2026-11-04T00:00:00Z',
            'harness_commit': SHAS['tools'], 'repos': shas, 'schemas': dict(SCHEMAS),
            'substrate': {'aeron': {k: '1.53.1' for k in release_cut.SUBSTRATE_AERON}, 'kit_pin': KIT_PIN,
                          'kit_jar': {'path': str(kp), 'sha256': h(kit), 'source_sha': SHAS['cluster-kit'],
                                      'derivation': 'rebuild-equal', 'tree_dirty': False}, 'sbe': '1.40.1',
                          **({'aeron_patches': patches} if patches else {})},
            'artifacts': art, 'harness': harness,
            'genesis': {'me': {'configVersion': 1, 'behaviorVersion': 2, 'commandLedgerCapacity': 100000, 'maxWireVersion': 15,
                               'genesisId': 'per-genesis'},
                        'core': {'configVersions': [1], 'behaviorVersion': 5, 'maxWireVersion': 15,
                                 'genesisId': 'per-genesis'}, 'order': ['me', 'bridges', 'core']},
            'driver_profiles': {'prod': {p: 'external' for p in release_cut.PROCESSES},
                                'dev': {**{p: 'embedded' for p in ('me', 'ae', 'projector')}, 'forwarder': 'external',
                                        'bridge': 'external'}},
            'retired': sorted(release_cut.RETIRED) + ['rc1-tools'], 'excluded': ['oms-execution-projector'],
            'build_record': self.record_ref(),
        }

    def put(self, rel, data):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return p

    def build(self, name, repo, source, data, times, tag=''):
        for i in range(times):
            p = self.put(f'builds/b{i}{tag}-{source[:4]}/{name}', data)      # one build root per build
            self.record.setdefault(name, []).append({'repo': repo, 'source_sha': source, 'path': str(p), 'sha256': h(data)})

    def blob(self, repo, commit, rel):
        """The git seam: the harness source at the cut's commit is the source file the World wrote."""
        name = {v[1]: k for k, v in release_cut.HARNESS_SOURCES.items()}.get(rel)
        want = self.m['harness_commit'] if repo == 'tools' else self.m['repos']['cluster-tools']
        if rel == release_cut.SBE_SCHEMA_IDS:
            key = release_cut.layout(self.m['schema'])['repo'] if repo == 'core' else repo
            return self.registry.get(repo) if commit == self.m['repos'].get(key) else None
        if rel == release_cut.INTERFACES_JSON:
            key = release_cut.layout(self.m['schema'])['repo'] if repo == 'core' else repo
            stated = self.interfaces.get(repo) if commit == self.m['repos'].get(key) else None
            return None if stated is None else json.dumps({'requires': stated}).encode()
        if rel == release_cut.MEMBER_AERON:
            key = release_cut.layout(self.m['schema'])['repo'] if repo == 'core' else repo
            return self.member_aeron.get(repo) if commit == self.m['repos'].get(key) else None
        if repo == 'match' and rel == release_cut.ME_JOURNAL_SOURCE:
            return self.me_journal if commit == self.m['repos'].get('match') else None
        if repo == 'cluster-tools' and rel == release_cut.CT_LOCK:
            return self.ct_lock if commit == want else None
        if name is None or commit != want:
            return None
        return Path(self.m['harness'][name]['source_path']).read_bytes()

    def write_record(self):
        self.put('builds/record.json', json.dumps(self.record).encode())

    def record_ref(self):
        p = self.root / 'builds/record.json'
        return {'path': str(p), 'sha256': h(p.read_bytes())}

    def refresh_record(self, m):
        self.write_record()
        m['build_record'] = self.record_ref()
        self.m['build_record'] = self.record_ref()

    @staticmethod
    def entry(path, source, derivation):
        return {'path': str(path), 'sha256': h(Path(path).read_bytes()), 'source_sha': source, 'derivation': derivation,
                'tree_dirty': False, 'kind': 'product'}

    def tag_jar(self, name, kit='0.1.2'):
        repo = release_cut.PRODUCT[name]['repo']
        p = self.put('old/' + name, engine_jar(name, kit=kit, schema_text={**SCHEMA_TEXT, **OLD_SCHEMA_TEXT}, marker=b' tag'))
        return p, TAG[repo]


class CheckerBase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.w = World(self.temp.name)
        patch = mock.patch.object(release_cut, 'git_blob', self.w.blob); patch.start(); self.addCleanup(patch.stop)

    def tearDown(self):
        self.temp.cleanup()

    def check(self, m, rules=release_cut.RULES, cls=None):
        return release_cut.check(m, cls=cls, rules=rules)

    def refused(self, m, expected, cls=None, exact=True):
        """``expected`` rules refuse ``m``; with exactly those switched off it passes (the RED is the rule's)."""
        found = self.check(m, cls=cls)
        rules = set(found.by_rule())
        if exact:
            self.assertEqual(rules, set(expected), found.items)
        else:
            self.assertTrue(set(expected) <= rules, found.items)
        off = self.check(m, rules=tuple(r for r in release_cut.RULES if r not in rules), cls=cls)
        self.assertEqual(off.items, [], 'passes with the refusing rules switched off')
        return found


class PassingCutTest(CheckerBase):
    def test_the_cut_passes(self):
        self.assertEqual(self.check(self.w.m).items, [])

    def test_cli_exit_codes(self):
        good = self.w.put('cut.json', json.dumps(self.w.m).encode())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(release_cut.main(['check', str(good)]), 0)
            bad = copy.deepcopy(self.w.m); bad['genesis']['me']['behaviorVersion'] = 1
            badp = self.w.put('bad.json', json.dumps(bad).encode())
            self.assertEqual(release_cut.main(['check', str(badp)]), 1)
        self.assertIn('K6 genesis.me.behaviorVersion must be 2', out.getvalue())


class CutLayoutTest(CheckerBase):
    """A new cut declares rc2-cut/2 with repo key core and core-* jars; a cut written before the rename (rc2-cut/1, repo key
    assets, assets-* jars) stays readable as written. Mixing the two is refused."""

    def old_world(self):
        w = World(Path(self.temp.name) / 'old', OLD_SCHEMA)
        patch = mock.patch.object(release_cut, 'git_blob', w.blob); patch.start(); self.addCleanup(patch.stop)
        return w

    def test_a_new_cut_is_rc2_cut_5_with_repo_key_core(self):
        self.assertEqual(release_cut.SCHEMA, 'rc2-cut/5')
        self.assertEqual(self.w.m['schema'], 'rc2-cut/5')
        self.assertIn('core', self.w.m['repos']); self.assertNotIn('assets', self.w.m['repos'])
        self.assertLessEqual({CLUSTER, PROJECTOR}, set(self.w.m['artifacts']))
        self.assertEqual(self.check(self.w.m).items, [])

    def test_layout_5_lists_the_market_data_service_the_genesis_tool_and_the_simulator(self):
        products = release_cut.product('rc2-cut/5')
        self.assertEqual({k: (v['repo'], v['lang']) for k, v in products.items()
                          if k in ('oe-marketdata', 'ct-genesis', 'market-sim')},
                         {'oe-marketdata': ('gateway', 'cpp'), 'ct-genesis': ('cluster-tools', 'cpp'), 'market-sim': ('tools', 'go')})
        self.assertNotIn('oe-marketdata', release_cut.product('rc2-cut/4'))
        self.assertEqual(release_cut.fixture_names('rc2-cut/5')['marketdata'], 'oe-marketdata')
        self.assertNotIn('marketdata', release_cut.fixture_names('rc2-cut/4'))
        self.assertEqual(release_cut.LAYOUTS['rc2-cut/5']['retired'], {'core-bridge', 'oms-app', 'match-gateway'})
        self.assertLessEqual({'oe-marketdata', 'ct-genesis', 'market-sim'}, set(self.w.m['artifacts']))
        self.assertEqual(self.check(self.w.m).items, [])

    def test_a_layout_5_cut_without_the_three_is_refused(self):
        m = copy.deepcopy(self.w.m)
        for name in ('oe-marketdata', 'ct-genesis', 'market-sim'):
            del m['artifacts'][name]
        self.assertIn(('K9', 'artifacts: missing ct-genesis, market-sim, oe-marketdata'), self.check(m).items)

    def test_a_layout_4_cut_is_still_accepted(self):
        w = World(Path(self.temp.name) / 'four', 'rc2-cut/4')
        patch = mock.patch.object(release_cut, 'git_blob', w.blob); patch.start(); self.addCleanup(patch.stop)
        self.assertNotIn('oe-marketdata', w.m['artifacts'])
        self.assertEqual(release_cut.check(w.m).items, [])

    def test_the_simulator_is_two_byte_equal_builds_carrying_the_tools_commit(self):
        m = copy.deepcopy(self.w.m); m['artifacts']['market-sim']['derivation'] = 'binary-build-info'
        self.assertIn(('K4', 'market-sim: binary-build-info is the C++ derivation; a Go tool is derived by rebuild-equal'),
                      self.refused(m, {'K4'}).items)
        data = b'ELF go market-sim unknown'
        p = self.w.put('artifacts/market-sim', data)
        self.w.record['market-sim'] = []
        self.w.build('market-sim', 'tools', SHAS['tools'], data, 2, tag='-unstamped')
        m = copy.deepcopy(self.w.m); m['artifacts']['market-sim'] = World.entry(p, SHAS['tools'], 'rebuild-equal')
        self.w.refresh_record(m)
        self.assertIn(('K4', f'market-sim: the binary does not carry its source sha {SHAS["tools"]} (main.sourceSha not linked)'),
                      self.refused(m, {'K4'}).items)
        self.w.record['market-sim'][1]['sha256'] = '0' * 64
        self.w.put(self.w.record['market-sim'][1]['path'], b'other')
        self.w.record['market-sim'][1]['sha256'] = h(b'other')
        self.w.refresh_record(m)
        self.assertIn(('K4', f'market-sim: no two byte-equal builds of {SHAS["tools"]} in the build record (rebuild-equal not shown)'),
                      self.check(m).items)

    def test_the_market_data_service_carries_its_schema_identities(self):
        data = b'ELF oe-marketdata ' + SHAS['gateway'].encode() + b' ' + SCHEMAS['order'].encode()      # not the money schema
        p = self.w.put('artifacts/oe-marketdata', data)
        self.w.record['oe-marketdata'] = []
        self.w.build('oe-marketdata', 'gateway', SHAS['gateway'], data, 1, tag='-nojournal')
        m = copy.deepcopy(self.w.m); m['artifacts']['oe-marketdata'] = World.entry(p, SHAS['gateway'], 'binary-build-info')
        self.w.refresh_record(m)
        found = self.refused(m, {'K2'})
        self.assertIn(('K2', f'oe-marketdata: the build identity does not carry schemas.money {SCHEMAS["money"]}'),
                      found.items)

    def test_an_old_cut_is_still_accepted(self):
        w = self.old_world()
        self.assertEqual(w.m['schema'], OLD_SCHEMA)
        self.assertIn('assets', w.m['repos'])
        self.assertLessEqual({'assets-cluster.jar', 'assets-projector.jar'}, set(w.m['artifacts']))
        self.assertEqual(release_cut.check(w.m).items, [])

    def test_an_old_cut_with_the_new_repo_key_or_jar_names_is_refused(self):
        w = self.old_world()
        m = copy.deepcopy(w.m); m['repos']['core'] = m['repos'].pop('assets')
        found = release_cut.check(m)
        self.assertIn('K9', found.by_rule())
        self.assertTrue(any('core' in t for r, t in found.items if r == 'K9' and t.startswith('repos')), found.items)
        m = copy.deepcopy(w.m); m['schema'] = release_cut.SCHEMA            # assets-* jars under the new schema
        found = release_cut.check(m)
        self.assertIn('K9', found.by_rule())
        self.assertTrue(any('artifacts: missing' in t and 'core-cluster.jar' in t for _, t in found.items), found.items)

    def test_a_new_cut_with_the_old_repo_key_is_refused(self):
        m = copy.deepcopy(self.w.m); m['repos']['assets'] = m['repos'].pop('core')
        self.assertIn('K9', self.check(m).by_rule())

    def test_an_unknown_schema_is_refused(self):
        m = copy.deepcopy(self.w.m); m['schema'] = 'rc2-cut/6'
        found = release_cut.check_cut(m)
        self.assertIn(('K9', "schema must be one of rc2-cut/1, rc2-cut/2, rc2-cut/3, rc2-cut/4, rc2-cut/5, got 'rc2-cut/6'"),
                      found.items)

    def test_core_bridge_is_retired_in_a_new_cut_and_assets_bridge_stays_retired(self):
        for name in ('core-bridge', 'assets-bridge'):
            with self.subTest(name=name):
                m = copy.deepcopy(self.w.m)
                p = self.w.put(f'old/{name}.jar', name.encode())
                m['artifacts'][name] = World.entry(p, TAG['core'], 'attested')
                self.refused(m, {'K5'})
        m = copy.deepcopy(self.w.m); m['retired'] = [r for r in m['retired'] if r != 'core-bridge']
        self.assertIn(('K9', 'retired: must list core-bridge, match-gateway, oms-app'), self.check(m).items)

    def tool(self, m, name='core-bridge.jar', builds=2, **over):
        """A tools.core-dump entry: the core-bridge jar built twice from the cut's core commit (money schema inside)."""
        data = jar_bytes({'MANIFEST': b'jar core-bridge', 'sbe/money-schema.xml': SCHEMA_TEXT['money']})
        p = self.w.put('artifacts/' + name, data)
        self.w.record.pop('core-bridge.jar', None)
        self.w.build('core-bridge.jar', 'core', SHAS['core'], data, builds, tag='t')
        self.w.refresh_record(m)
        entry = dict(World.entry(p, SHAS['core'], 'rebuild-equal'), kind='tool', main='com.openexchange.core.bridge.CoreDump')
        m['tools'] = {'core-dump': {**entry, **over}}
        return m

    def test_the_core_dump_jar_is_accepted_as_a_tool(self):
        """money-check runs CoreDump from the cut: the bridge jar is a tool there, never a service artifact."""
        m = self.tool(copy.deepcopy(self.w.m))
        self.assertEqual(self.check(m).items, [])
        self.assertEqual(release_cut.tool_path(m, 'core-dump')[0], Path(m['tools']['core-dump']['path']))

    def test_a_tool_entry_is_checked_like_an_artifact(self):
        self.refused(self.tool(copy.deepcopy(self.w.m), kind='product'), {'K9'})
        self.refused(self.tool(copy.deepcopy(self.w.m), main='com.openexchange.core.bridge.BridgeMain'), {'K9'})
        self.refused(self.tool(copy.deepcopy(self.w.m), builds=1), {'K4'})
        self.refused(self.tool(copy.deepcopy(self.w.m), source_sha='f' * 40), {'K4'})
        self.refused(self.tool(copy.deepcopy(self.w.m), name='other.jar'), {'K9'})
        m = self.tool(copy.deepcopy(self.w.m)); m['tools']['bridge'] = m['tools'].pop('core-dump')
        self.refused(m, {'K9'})
        m = self.tool(copy.deepcopy(self.w.m)); m['tools']['core-dump']['sha256'] = '0' * 64
        self.assertIn('K1', self.check(m).by_rule())
        with self.assertRaisesRegex(ValueError, 'does not hash'):
            release_cut.tool_path(m, 'core-dump')
        with self.assertRaisesRegex(ValueError, 'no tools.core-dump'):
            release_cut.tool_path(copy.deepcopy(self.w.m), 'core-dump')

    def test_the_bridge_jar_as_a_service_artifact_is_still_retired(self):
        m = self.tool(copy.deepcopy(self.w.m))
        m['artifacts']['core-bridge'] = dict(m['tools']['core-dump'], kind='product')
        del m['artifacts']['core-bridge']['main']
        self.assertIn('K5', self.check(m).by_rule())

    def test_the_core_repo_of_either_layout(self):
        self.assertEqual(release_cut.core_repo(self.w.m), SHAS['core'])
        self.assertEqual(release_cut.core_repo(self.old_world().m), SHAS['core'])


class RuleRedTest(CheckerBase):
    def test_k1_rehash_dirty_tree_and_missing_source(self):
        m = copy.deepcopy(self.w.m)
        Path(m['harness']['core_probe']['path']).write_bytes(b'changed')
        self.refused(m, {'K1'})
        m = copy.deepcopy(self.w.m); m['artifacts']['aeronmd']['tree_dirty'] = True
        self.refused(m, {'K1'})

    def test_k2_embedded_schema_identity(self):
        m = copy.deepcopy(self.w.m); m['schemas']['me_journal'] = '9' * 64      # the C++ bridge and the ME jar both disagree
        self.refused(m, {'K2'})
        m = copy.deepcopy(self.w.m)
        data = engine_jar(CLUSTER, schema_text={**SCHEMA_TEXT, 'money': b'<money v6/>'})
        p = self.w.put('artifacts/core-cluster-v6.jar', data)
        self.w.record[CLUSTER] = []
        self.w.build(CLUSTER, 'core', SHAS['core'], data, 2, tag='v6')
        self.w.refresh_record(m)
        m['artifacts'][CLUSTER] = World.entry(p, SHAS['core'], 'rebuild-equal')
        self.refused(m, {'K2'})

    def test_k3_negative_build_in_a_product_kind(self):
        m = copy.deepcopy(self.w.m)
        p = self.w.put('artifacts/ct_forwarder_nc_norelease', b'nc')
        m['artifacts']['ct_forwarder_nc_norelease'] = World.entry(p, SHAS['cluster-tools'], 'binary-build-info')
        self.refused(m, {'K3'})
        m = copy.deepcopy(self.w.m)
        m['artifacts']['forwarder_b'] = World.entry(p, SHAS['cluster-tools'], 'binary-build-info')
        self.refused(m, {'K3'})

    def test_k4_source_not_the_repo_entry_and_not_derived(self):
        m = copy.deepcopy(self.w.m); m['artifacts']['ct-bridge']['source_sha'] = 'f' * 40
        self.refused(m, {'K4'})
        m = copy.deepcopy(self.w.m); m['artifacts']['match-cluster.jar']['derivation'] = 'attested'
        self.refused(m, {'K4'})
        self.assertEqual(self.check(m, cls='rig').items, [])     # attested is refused in a product kind only
        m = copy.deepcopy(self.w.m); self.w.record['match-cluster.jar'].pop(); self.w.refresh_record(m)
        self.refused(m, {'K4'})                                   # one build is not rebuild-equal

    def test_no_older_build_is_exempt_in_any_class(self):
        """The upgrade_from / old_artifacts exemption is gone with the clean genesis: an older build named in a cut is an
        unknown key in a product cut and in a rig alike."""
        p, src = self.w.tag_jar('match-cluster.jar')
        for block in ('upgrade_from', 'old_artifacts'):
            m = copy.deepcopy(self.w.m)
            m[block] = {'match-cluster.jar': {'path': str(p), 'sha256': h(p.read_bytes()), 'source_sha': src}}
            for cls in (None, 'rig'):
                with self.subTest(block=block, cls=cls):
                    self.assertIn(('K9', f'manifest: unknown key(s) {block}'), self.check(m, cls=cls).items)
        with self.assertRaises(SystemExit):
            with contextlib.redirect_stderr(io.StringIO()):
                release_cut.main(['check', str(self.w.put('cut.json', json.dumps(self.w.m).encode())), '--old-pins', 'x'])

    def test_k5_retired_artifact(self):
        m = copy.deepcopy(self.w.m)
        p = self.w.put('artifacts/oms-app.jar', b'oms')
        m['artifacts']['oms-app'] = World.entry(p, SHAS['core'], 'attested')
        self.refused(m, {'K5'})

    def test_k6_genesis_block(self):
        for edit in (lambda m: m['genesis']['me'].update(behaviorVersion=1),
                     lambda m: m['genesis']['me'].update(maxWireVersion=12),
                     lambda m: m['genesis']['me'].update(configVersion=True),          # a bool is not the integer 1
                     lambda m: m['genesis']['core'].update(configVersions=[1, 2, 3]),
                     lambda m: m['genesis']['core'].update(configVersions=[1.0]),
                     lambda m: m['genesis']['core'].update(behaviorVersion=3),
                     lambda m: m['genesis']['core'].update(maxWireVersion=11),
                     lambda m: m['genesis']['core'].update(genesisId=7),
                     lambda m: [m['genesis'][k].update(genesisId=15112027) for k in ('me', 'core')]):
            m = copy.deepcopy(self.w.m); edit(m)
            with self.subTest(m=m['genesis']):
                self.refused(m, {'K6'})
        m = copy.deepcopy(self.w.m); [m['genesis'][k].update(genesisId=15112027) for k in ('me', 'core')]
        self.assertEqual(self.check(m, cls='rig').items, [])     # a rig manifest may carry the genesis it ran
        import core_contracts
        m = copy.deepcopy(self.w.m); [m['genesis'][k].update(genesisId=core_contracts.GENESIS_DERIVATION) for k in ('me', 'core')]
        self.assertEqual(self.check(m).items, [])               # the per-run derivation is accepted in a product kind

    def test_k6_every_genesis_record_value_is_explicit(self):
        """Strict: the core behaviour, the core and ME wire ceilings and the core's one CoreConfig are stated in the cut,
        never defaulted. A missing key is refused by name (K9 for the key, K6 for the record value)."""
        for scope, key, want in (('core', 'behaviorVersion', 5), ('core', 'maxWireVersion', 15), ('core', 'configVersions', [1]),
                                 ('me', 'maxWireVersion', 15), ('me', 'behaviorVersion', 2), ('me', 'configVersion', 1)):
            m = copy.deepcopy(self.w.m); del m['genesis'][scope][key]
            with self.subTest(scope=scope, key=key):
                found = self.check(m)
                self.assertIn(('K6', f'genesis.{scope}.{key} is missing: it must be {want!r}'), found.items)
                self.assertIn(('K9', f'genesis.{scope}: missing key(s) {key}'), found.items)
        self.assertEqual(release_cut.GENESIS_RECORD, {'me': {'configVersion': 1, 'behaviorVersion': 2, 'maxWireVersion': 15},
                                                      'core': {'configVersions': [1], 'behaviorVersion': 5,
                                                               'maxWireVersion': 15}})
        m = copy.deepcopy(self.w.m); m['genesis']['core']['behaviorVersion'] = 4
        self.assertIn(('K6', 'genesis.core.behaviorVersion must be 5, got 4'), self.check(m).items)

    def test_k6_the_record_is_what_the_pinned_engines_state(self):
        """An engine commit that raises its behaviour or its wire makes the record stale: refused by name at cut time."""
        for repo, name, stated, text in (
                ('core', 'core-behaviour', [6, 6], 'GENESIS_RECORD.core.behaviorVersion is 5, core states core-behaviour [6, 6]'),
                ('core', 'money-wire', [15, 16], 'GENESIS_RECORD.core.maxWireVersion is 15, core states money-wire [15, 16]'),
                ('match', 'match-behaviour', [3, 3], 'GENESIS_RECORD.me.behaviorVersion is 2, match states match-behaviour [3, 3]'),
                ('match', 'order-wire', [16, 16], 'GENESIS_RECORD.me.maxWireVersion is 15, match states order-wire [16, 16]')):
            with self.subTest(name=name), mock.patch.dict(self.w.interfaces[repo], {name: stated}):
                found = self.refused(copy.deepcopy(self.w.m), {'K6'})
                self.assertEqual(found.items, [('K6', text + ' at the pinned commit: the record is stale')])
        with mock.patch.object(self.w, 'me_journal', b'<another version/>'):
            found = self.refused(copy.deepcopy(self.w.m), {'K6'})
            self.assertEqual(found.items, [('K6', 'repos.match: the ME journal schema at the pinned commit is not '
                                                  'schemas/me-journal-schema-4.xml: the harness cannot read its journal')])
        with mock.patch.dict(self.w.interfaces, {'match': None}):
            found = self.refused(copy.deepcopy(self.w.m), {'K6'})
            self.assertEqual(found.items, [('K6', 'repos.match: interfaces.json missing at the pinned commit')])
        with mock.patch.dict(self.w.interfaces, {'match': {'order-wire': [15, 15]}}):
            self.refused(copy.deepcopy(self.w.m), {'K6'})

    def test_k7_driver_profiles(self):
        m = copy.deepcopy(self.w.m); m['driver_profiles']['prod']['projector'] = 'embedded'
        self.refused(m, {'K7'})
        m = copy.deepcopy(self.w.m); m['driver_profiles']['dev']['me'] = 'java_media_driver'
        self.refused(m, {'K7'})
        m = copy.deepcopy(self.w.m); m['harness']['t1_core_driver']['driver_mode'] = 'host'
        self.refused(m, {'K7'})

    def test_k8_mixed_aeron(self):
        m = copy.deepcopy(self.w.m); m['substrate']['aeron']['ae'] = '1.53.0'   # the older Aeron set
        self.refused(m, {'K8'})

    def test_k8_the_members_carry_the_copy(self):
        """The version string is the same in both Aerons, so only the class bytes tell them apart."""
        for name, repo in (('match-cluster.jar', 'match'), (CLUSTER, 'core')):
            for case, member in (('official', MEMBER_CLASSES[1]), ('none', {}),
                                 ('mixture', {**MEMBER_CLASSES[2], 'io/aeron/cluster/Election.class': b'other'})):
                with self.subTest(name=name, case=case), tempfile.TemporaryDirectory() as root:
                    w = World(root)
                    data = engine_jar(name, member=member)
                    p = w.put('artifacts/' + name, data)
                    w.record[name] = []
                    w.build(name, repo, SHAS[repo], data, 2, tag='aeron')
                    w.refresh_record(w.m)
                    w.m['artifacts'][name] = w.entry(p, SHAS[repo], 'rebuild-equal')
                    with mock.patch.object(release_cut, 'git_blob', w.blob):
                        found = self.refused(w.m, {'K8'})
                    self.assertIn('another Aeron', found.items[0][1])

    def test_k8_the_lists_of_the_engines(self):
        for case, listed, text in (('missing', None, 'names no classes of cluster-consensus 2'),
                                   ('without the number', b'1 aa x.class\n', 'names no classes of cluster-consensus 2'),
                                   ('not a list', b'2 aa\n', 'not readable')):
            with self.subTest(case=case), mock.patch.dict(self.w.member_aeron, {'core': listed}):
                found = self.refused(copy.deepcopy(self.w.m), {'K8'})
                self.assertIn(text, found.items[0][1])
        with mock.patch.dict(self.w.member_aeron, {'core': MEMBER_AERON + b'2 aa io/aeron/cluster/More.class\n'}):
            found = self.refused(copy.deepcopy(self.w.m), {'K8'})
            self.assertTrue(any('list other classes' in text for _, text in found.items), found.items)

    def test_k9_unknown_missing_and_short(self):
        for edit in (lambda m: m['substrate'].update(aeron_mixed=True),          # No exception key exists
                     lambda m: m['driver_profiles'].update(projector_embedded=True),
                     lambda m: m.pop('genesis'),
                     lambda m: m['repos'].update(match='c356895'),
                     lambda m: m.update(members={'ae2': {'artifact': 'x'}})):
            m = copy.deepcopy(self.w.m); edit(m)
            with self.subTest():
                self.refused(m, {'K9'}, exact=False)

    def test_k10_kit_pins(self):
        m = copy.deepcopy(self.w.m)
        data = engine_jar(PROJECTOR, kit='0.1.11-runtime.20261104.rc2s17.g80502de')
        p = self.w.put('artifacts/core-projector-k11.jar', data)
        self.w.record[PROJECTOR] = []
        self.w.build(PROJECTOR, 'core', SHAS['core'], data, 2, tag='k11')
        self.w.refresh_record(m)
        m['artifacts'][PROJECTOR] = World.entry(p, SHAS['core'], 'rebuild-equal')
        self.refused(m, {'K10'})

    def test_k12_schema_id_registry_differs_between_pinned_repos(self):
        """A cut whose gateway copy of sbe-schema-ids.txt differs is refused naming both groups of repos; the same cut with
        every copy equal passes (the negative control is the passing cut, test_the_cut_passes)."""
        self.w.registry['gateway'] = REGISTRY + b'3 com.match.infrastructure.journal.generated match:x.xml\n'
        found = self.refused(copy.deepcopy(self.w.m), {'K12'})
        self.assertEqual(found.items, [('K12', 'sbe-schema-ids.txt is not byte-identical across the pinned repos: '
                                               f'core, match, cluster-tools, tools sha256 {h(REGISTRY)[:12]}; '
                                               f'gateway sha256 {h(self.w.registry["gateway"])[:12]}')])

    def test_k12_schema_id_registry_missing_in_a_pinned_repo(self):
        del self.w.registry['match']
        found = self.refused(copy.deepcopy(self.w.m), {'K12'})
        self.assertEqual(found.items, [('K12', 'sbe-schema-ids.txt missing at the pinned commit of: match')])

    def test_k12_the_core_repo_of_an_old_layout_is_read_by_its_repo_key(self):
        w = World(Path(self.temp.name) / 'old', schema=OLD_SCHEMA)
        w.registry['core'] = b'other'
        with mock.patch.object(release_cut, 'git_blob', w.blob):
            found = release_cut.check(w.m)
        self.assertIn(('K12', 'sbe-schema-ids.txt is not byte-identical across the pinned repos: '
                              f'match, cluster-tools, tools sha256 {h(REGISTRY)[:12]}; assets sha256 {h(b"other")[:12]}'),
                      found.items)

    def test_k12_runs_at_cut_time_only(self):
        """A cut manifest checked by itself reads the registry copies; a fixture check re-reads the cut, never the repos."""
        with mock.patch.object(release_cut, '_schema_ids_k12') as k12, \
                mock.patch.object(release_cut, 'check_fixture', return_value=release_cut.Findings(release_cut.RULES)):
            release_cut.check({'manifest_kind': 's17-x'}, cut=self.w.m)
            k12.assert_not_called()
            release_cut.check(self.w.m)
            k12.assert_called_once()

class SchemaIdRegistryGitTest(unittest.TestCase):
    """K12 through real git: the registry is read at each repo's pinned commit (not the work tree), and a repo path that is
    not set is a K12 refusal naming its variable."""

    def setUp(self):
        import os
        import subprocess
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.paths, self.repos = {}, {}
        env = {**os.environ, 'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_AUTHOR_NAME': 't', 'GIT_AUTHOR_EMAIL': 't@t',
               'GIT_COMMITTER_NAME': 't', 'GIT_COMMITTER_EMAIL': 't@t'}
        self.git = lambda repo, *a: subprocess.run(['git', '-C', str(repo), *a], check=True, capture_output=True,
                                                   env=env).stdout.decode().strip()
        for key in release_cut.SBE_SCHEMA_ID_REPOS:
            repo = Path(self.temp.name) / key
            repo.mkdir()
            self.git(repo, 'init', '-q')
            (repo / 'sbe-schema-ids.txt').write_bytes(REGISTRY)
            self.git(repo, 'add', 'sbe-schema-ids.txt')
            self.git(repo, 'commit', '-q', '-m', 'registry')
            self.paths[key], self.repos[key] = repo, self.git(repo, 'rev-parse', 'HEAD')
        patch = mock.patch.dict(release_cut.REPO_PATHS, self.paths); patch.start(); self.addCleanup(patch.stop)

    def k12(self):
        f = release_cut.Findings(release_cut.RULES)
        release_cut._schema_ids_k12(f, {'schema': release_cut.SCHEMA, 'repos': dict(self.repos)})
        return f.items

    def test_equal_copies_pass_and_a_later_commit_does_not_count(self):
        self.assertEqual(self.k12(), [])
        repo = self.paths['gateway']
        (repo / 'sbe-schema-ids.txt').write_bytes(b'changed after the pin')       # work tree and a later commit: not pinned
        self.git(repo, 'commit', '-q', '-am', 'later')
        self.assertEqual(self.k12(), [])

    def test_a_differing_pinned_copy_is_refused(self):
        repo = self.paths['gateway']
        (repo / 'sbe-schema-ids.txt').write_bytes(b'changed')
        self.git(repo, 'commit', '-q', '-am', 'drift')
        self.repos['gateway'] = self.git(repo, 'rev-parse', 'HEAD')
        self.assertEqual(self.k12(), [('K12', 'sbe-schema-ids.txt is not byte-identical across the pinned repos: '
                                              f'core, match, cluster-tools, tools sha256 {h(REGISTRY)[:12]}; '
                                              f'gateway sha256 {h(b"changed")[:12]}')])

    def test_an_unset_repo_path_is_refused_naming_its_variable(self):
        from machine_paths import UnsetPath
        release_cut.REPO_PATHS['match'] = UnsetPath('CUT_MATCH_REPO', 'the match git work tree')
        items = self.k12()
        self.assertEqual(len(items), 1, items)
        self.assertEqual(items[0][0], 'K12')
        self.assertIn('repos.match: sbe-schema-ids.txt not readable: CUT_MATCH_REPO is not set', items[0][1])


class GuardedRowRedTest(CheckerBase):
    """Each GUARDED row's manifest is refused by the checker (rows 02, 11, 22, 24, 26, 41, 52)."""

    def swap(self, name, path, source, derivation='rebuild-equal'):
        m = copy.deepcopy(self.w.m)
        m['artifacts'][name] = World.entry(path, source, derivation)
        return m

    def test_row_02_tag_me_jar_in_a_product_cut(self):
        p, src = self.w.tag_jar('match-cluster.jar')
        found = self.refused(self.swap('match-cluster.jar', p, src), {'K2', 'K4'}, exact=False)
        self.assertIn('K10', found.by_rule())                 # the tag jar was also built on kit 0.1.2

    def test_row_11_tag_ae_jar_in_a_product_cut(self):
        p, src = self.w.tag_jar(CLUSTER)
        self.refused(self.swap(CLUSTER, p, src), {'K2', 'K4'}, exact=False)

    def test_row_22_assets_bridge_in_a_core_manifest(self):
        m = copy.deepcopy(self.w.m)
        p = self.w.put('old/assets-bridge.jar', b'bridge')
        m['artifacts']['assets-bridge'] = World.entry(p, TAG['core'], 'attested')
        self.refused(m, {'K5'})

    def test_row_24_oms_app_in_a_core_manifest(self):
        m = copy.deepcopy(self.w.m)
        p = self.w.put('old/oms-app.jar', b'oms')
        m['artifacts']['oms-app'] = World.entry(p, '3' * 40, 'attested')
        self.refused(m, {'K5'})

    def test_row_26_tag_projector_jar_in_a_product_cut(self):
        p, src = self.w.tag_jar(PROJECTOR, kit=None)      # the tag projector carries no kit pom
        self.refused(self.swap(PROJECTOR, p, src), {'K2', 'K4'}, exact=False)

    def test_row_41_a_second_jar_for_one_engine_member(self):
        p, src = self.w.tag_jar(CLUSTER)
        m = copy.deepcopy(self.w.m)
        m['members'] = {'ae2': {'artifact': {'path': str(p), 'sha256': h(p.read_bytes()), 'source_sha': src}}}
        self.refused(m, {'K9', 'K4'})
        m = copy.deepcopy(self.w.m)
        m['artifacts'][CLUSTER + '@ae2'] = World.entry(p, src, 'rebuild-equal')
        self.refused(m, {'K9', 'K4'})

    def test_row_52_older_match_jar_in_an_s17_cut(self):
        older = '4' * 40        # match cd3d79e, built and labelled honestly, beside the cut core jar
        data = engine_jar('match-cluster.jar', kit='0.1.11-runtime.20261104.rc2s17.g80502de', marker=b' older')
        p = self.w.put('old/match-cluster-older.jar', data)
        m = self.swap('match-cluster.jar', p, older)
        self.w.build('match-cluster.jar', 'match', older, data, 2, tag='older'); self.w.refresh_record(m)
        found = self.refused(m, {'K4'}, exact=False)
        self.assertIn('K10', found.by_rule())
        m = copy.deepcopy(self.w.m)
        m['artifacts']['match-cluster.jar@me1'] = World.entry(p, older, 'rebuild-equal')
        self.refused(m, {'K9', 'K4'})


class FixtureManifestTest(CheckerBase):
    """A fixture manifest is checked against its cut; a ``*_b`` stage is refused in a product kind."""

    def fixture(self, b=False):
        a = self.w.m['artifacts']
        libs = {n: {'path': a[n]['path'], 'sha256': a[n]['sha256']} for n in ('aeronmd', 'libaeron_driver.so', 'libaeron.so')}
        slot = lambda n, key: {'path': a[n]['path'], 'sha256': a[n]['sha256'], 'source_sha': a[n]['source_sha'],
                               'driver': 'external', 'target': n, 'libs': libs}
        art = {'me': {k: a['match-cluster.jar'][k] for k in ('path', 'sha256', 'source_sha')},
               'ae': {k: a[CLUSTER][k] for k in ('path', 'sha256', 'source_sha')},
               'projector': {k: a[PROJECTOR][k] for k in ('path', 'sha256', 'source_sha')},
               'forwarder': slot('ct-forwarder', 'forwarder'), 'bridge': slot('ct-bridge', 'bridge'),
               'forwarder_b': slot('ct-forwarder', 'forwarder_b') if b else None,
               'bridge_b': slot('ct-bridge', 'bridge_b') if b else None, 'shadow': None}
        h_ = self.w.m['harness']
        return {'schema_version': 2, 'topology': 'core', 'manifest_kind': 's17-ext', 'artifacts': art,
                'harness_commit': self.w.m['harness_commit'], 'harness_dirty': False,
                'engine_driver': 'external', 'projector_driver': 'external',
                **{k: {'path': h_[k]['path'], 'sha256': h_[k]['sha256']} for k in ('core_probe', 'journal_probe',
                                                                                    't1_me_driver', 't1_core_driver')}}

    def test_derived_rig_manifest_passes(self):
        self.assertEqual(release_cut.check(self.fixture(), self.w.m, 'rig').items, [])

    def test_a_b_stage_is_refused_in_a_product_kind(self):
        found = release_cut.check(self.fixture(b=True), self.w.m, 'product')
        self.assertEqual(found.by_rule(), ['K3'])
        self.assertEqual(release_cut.check(self.fixture(b=True), self.w.m, 'rig').items, [])

    def test_a_slot_running_the_cut_core_dump_jar_is_refused(self):
        """The tool-only jar is in the cut, yet a fixture slot that stages it (the Java bridge as a service) is refused."""
        cut = CutLayoutTest.tool(self, copy.deepcopy(self.w.m))
        tool = cut['tools']['core-dump']
        m = self.fixture()
        m['artifacts']['bridge'] = dict(m['artifacts']['bridge'], path=tool['path'], sha256=tool['sha256'],
                                        source_sha=tool['source_sha'])
        found = release_cut.check(m, cut, 'rig')
        self.assertIn('K5', found.by_rule(), found.items)

    def test_bytes_outside_the_cut_are_refused(self):
        m = self.fixture()
        p = self.w.put('foreign.jar', b'foreign')
        m['artifacts']['ae'] = {'path': str(p), 'sha256': h(b'foreign'), 'source_sha': SHAS['core']}
        self.assertEqual(release_cut.check(m, self.w.m, 'rig').by_rule(), ['K4'])

    def a03(self, kind, target='ct_forwarder_nc_norelease', slots=None):
        """An A03-shaped rig manifest: ``forwarder_b`` a negative target of the cut's ct commit (its stamp inside)."""
        m = self.fixture()
        p = self.w.put(f'artifacts/{target}', b'nc ' + SHAS['cluster-tools'].encode())
        m['manifest_kind'] = kind
        m['artifacts']['forwarder_b'] = {'path': str(p), 'sha256': h(p.read_bytes()), 'source_sha': SHAS['cluster-tools'],
                                         'driver': 'external', 'target': target}
        m['slot_artifacts'] = slots or {'fwd0': 'forwarder_b', 'fwd1': 'forwarder_b', 'bridge0': 'bridge', 'bridge1': 'bridge',
                                        'shadow0': None}
        return m

    def test_the_declared_a03_phase_1_exception_and_nowhere_else(self):
        """A negative target in a GREEN rig kind is refused; the A03
        kinds stage ct_forwarder_nc_norelease in both forwarder slots with build A as forwarder; the RED kinds stage theirs.
        RED 5d0339f: the checker accepted the A03 negative staging on any rig kind (s17 included)."""
        for kind in ('s17-a03', 's17-a03-embedded'):
            with self.subTest(kind=kind):
                self.assertEqual(release_cut.check(self.a03(kind), self.w.m, 'rig').items, [])
        red = self.a03('s17-red-a03'); red['artifacts']['forwarder'] = None
        self.assertEqual(release_cut.check(red, self.w.m, 'rig').items, [])
        for why, m in {'GREEN kind': self.a03('s17'),
                       'other nc target': self.a03('s17-a03', target='ct_forwarder_nc_noresync'),
                       'one slot only': self.a03('s17-a03', slots={'fwd0': 'forwarder_b', 'fwd1': 'forwarder',
                                                                   'bridge0': 'bridge', 'bridge1': 'bridge', 'shadow0': None})}.items():
            with self.subTest(refused=why):
                found = release_cut.check(m, self.w.m, 'rig')
                self.assertEqual(found.by_rule(), ['K3'], found.items)
                self.assertIn('the declared A03 phase 1', ' '.join(t for _, t in found.items))

    def test_a_fixture_manifest_needs_its_cut(self):
        self.assertEqual(release_cut.check(self.fixture(), None).by_rule(), ['K9'])



# ------------------------------------------------------------------ log reader, audit, precheck, activation record

import struct
import shutil

MONEY_SCHEMA = b"""<?xml version="1.0" encoding="UTF-8"?>
<sbe:messageSchema xmlns:sbe="http://fixprotocol.io/2016/sbe" package="t" id="2" version="7" byteOrder="littleEndian">
  <types>
    <composite name="messageHeader"><type name="blockLength" primitiveType="uint16"/><type name="templateId" primitiveType="uint16"/>
      <type name="schemaId" primitiveType="uint16"/><type name="version" primitiveType="uint16"/></composite>
    <composite name="groupSizeEncoding"><type name="blockLength" primitiveType="uint16"/><type name="numInGroup" primitiveType="uint16"/></composite>
  </types>
  <sbe:message name="CoreConfig" id="70">
    <field name="correlationId" id="1" type="int64"/>
    <field name="configVersion" id="2" type="uint32"/>
    <field name="behaviorVersion" id="3" type="uint32"/>
    <field name="genesisId" id="4" type="int64" sinceVersion="7"/>
    <group name="markets" id="10" dimensionType="groupSizeEncoding"><field name="marketId" id="1" type="int32"/></group>
    <group name="assets" id="11" dimensionType="groupSizeEncoding"><field name="assetId" id="1" type="int32"/></group>
  </sbe:message>
</sbe:messageSchema>
"""
import core_contracts
GID = int(core_contracts.derive_genesis_id('rc2-000000000001'), 16)     # The run's derived id


def log_entry(recording_id, term_id, position, kind, service_id=-1):
    return struct.pack('<qqqqqiI', recording_id, term_id, 0, position, 1793726197000, service_id, kind) + b'\0' * 16


def data_frame(payload, flags=0xC0, term_offset=0):
    length = 32 + len(payload)
    frame = struct.pack('<iBBHiiiiq', length, 0, flags, 1, term_offset, 7, 100, 0, 0) + payload
    return frame + b'\0' * (((length + 31) & ~31) - length)


def core_config_payload(version, genesis_id, schema_version=7):
    app = struct.pack('<HHHH', 24, 70, 2, schema_version) + struct.pack('<qIIq', 0x7000 + version, version, version, genesis_id)
    app += struct.pack('<HH', 4, 0) + struct.pack('<HH', 4, 0)
    return struct.pack('<HHHH', 24, 1, 111, 8) + b'\0' * 24 + app


GO_VERSION = 'go1.26.4'


def arm64_sibling(w, cut_sha256):
    """The arm64 sibling of the World's cut: every C++ artifact as a publish job's arm64 file carrying its repo's commit (the
    Aeron driver files the Aeron version), and the simulator built twice from the tools commit."""
    arts = {}
    for name, entry in w.m['artifacts'].items():
        spec = release_cut.PRODUCT.get(name)
        if spec is None or spec['lang'] != 'cpp':
            continue
        repo, sha = spec['repo'], w.m['repos'][spec['repo']]
        driver = name in release_cut.AERON_DRIVER_FILES
        data = b'\x7fELF aarch64 ' + name.encode() + (b' aeron 1.53.1' if driver else b' source ' + sha.encode())
        p = w.put('arm64/' + name, data)
        arts[name] = {'repo': repo, 'path': str(p), 'sha256': h(data), 'source_sha': sha, 'origin': 'ci-publish',
                      'published': f'{repo}/{sha}/'}
        if not driver:
            arts[name]['reported_sha'] = sha
    for tool in release_cut.GO_TOOLS:
        data = b'\x7fELF aarch64 go ' + tool.encode() + b' ' + SHAS['tools'].encode()
        p = w.put('arm64/' + tool, data)
        arts[tool] = {'repo': 'tools', 'path': str(p), 'sha256': h(data), 'source_sha': SHAS['tools'],
                      'reported_sha': SHAS['tools'], 'origin': 'go-cross-build', 'builds': [h(data), h(data)],
                      'go_version': GO_VERSION}
    return {'schema': release_cut.SIBLING_SCHEMA, 'cut_id': w.m['cut_id'], 'cut_sha256': cut_sha256, 'arch': 'arm64',
            'artifacts': arts}


class Arm64SiblingTest(CheckerBase):
    """K11: the arm64 sibling is accepted only when every artifact derives from the cut by source sha; each RED names its
    artifact with the exact text and passes with K11 switched off."""

    def setUp(self):
        super().setUp()
        self.cut_path = self.w.put('cut.json', json.dumps(self.w.m).encode())
        self.cut_sha = h(self.cut_path.read_bytes())
        self.s = arm64_sibling(self.w, self.cut_sha)

    def sib(self, m, rules=release_cut.RULES):
        return release_cut.check(m, self.w.m, rules=rules, cut_sha256=self.cut_sha)

    def refused_k11(self, m, *texts):
        found = self.sib(m)
        self.assertEqual(sorted(found.items), sorted(('K11', t) for t in texts), found.items)
        self.assertEqual(self.sib(m, rules=tuple(r for r in release_cut.RULES if r != 'K11')).items, [],
                         'passes with K11 switched off')

    def replant(self, name, data):
        """Replace the arm64 file of ``name`` (its sha256 follows, so K1 stays quiet and only K11 can see it)."""
        entry = self.s['artifacts'][name]
        Path(entry['path']).write_bytes(data)
        entry['sha256'] = h(data)
        if 'builds' in entry:
            entry['builds'] = [h(data), h(data)]

    def test_the_sibling_derives_from_the_cut(self):
        self.assertEqual(sorted(self.s['artifacts']), sorted(
            ['ct-forwarder', 'ct-bridge', 'aeronmd', 'libaeron_driver.so', 'libaeron.so', 'oe-gateway', 'oe-stream',
             'oe-projector', 'oe-marketdata', 'ct-genesis', 'market-sim', 'obs-sampler']))
        self.assertEqual(self.sib(self.s).items, [])

    def test_planted_sibling_entry_with_another_source_sha(self):
        other = '9' * 40
        self.s['artifacts']['oe-gateway']['source_sha'] = other
        self.s['artifacts']['oe-gateway']['published'] = f'gateway/{other}/'
        self.refused_k11(self.s, 'arm64 set does not derive from the cut: oe-gateway')

    def test_planted_binary_built_from_another_commit(self):
        # declared right, but the file carries (and so reports) another commit
        self.replant('oe-stream', b'\x7fELF aarch64 oe-stream source ' + b'9' * 40)
        self.refused_k11(self.s, 'arm64 set does not derive from the cut: oe-stream')

    def test_planted_reported_sha_of_another_commit(self):
        self.s['artifacts']['ct-bridge']['reported_sha'] = '9' * 40
        self.refused_k11(self.s, 'arm64 set does not derive from the cut: ct-bridge')

    def test_planted_publish_prefix_of_another_commit(self):
        self.s['artifacts']['oe-projector']['published'] = 'gateway/' + '9' * 40 + '/'
        self.refused_k11(self.s, 'arm64 set does not derive from the cut: oe-projector')

    def test_planted_go_tool_from_another_tools_commit(self):
        other = '9' * 40
        self.replant('market-sim', b'\x7fELF aarch64 go market-sim ' + other.encode())
        self.s['artifacts']['market-sim'].update(source_sha=other, reported_sha=other)
        self.refused_k11(self.s, 'arm64 set does not derive from the cut: market-sim')

    def test_planted_driver_file_of_another_aeron(self):
        self.replant('aeronmd', b'\x7fELF aarch64 aeronmd aeron 1.49.0')
        self.refused_k11(self.s, 'arm64 set does not derive from the cut: aeronmd')

    def test_two_go_builds_that_differ(self):
        self.s['artifacts']['market-sim']['builds'][1] = '0' * 64
        self.refused_k11(self.s, 'go build is not reproducible: market-sim')

    def test_a_missing_artifact(self):
        del self.s['artifacts']['oe-stream']
        self.refused_k11(self.s, 'arm64 set misses an artifact: oe-stream')
        del self.s['artifacts']['market-sim']
        self.refused_k11(self.s, 'arm64 set misses an artifact: oe-stream', 'arm64 set misses an artifact: market-sim')

    def test_a_sibling_of_another_cut(self):
        self.s['cut_id'] = 'rc2-cut-0'
        self.refused_k11(self.s, 'arm64 set names another cut: rc2-cut-0 (the cut is rc2-cut-1)')
        self.s['cut_id'] = self.w.m['cut_id']
        self.s['cut_sha256'] = '0' * 64
        self.refused_k11(self.s, f'arm64 set names another cut manifest: cut_sha256 {"0" * 64} (the cut file is {self.cut_sha})')

    def test_an_edited_file_is_k1(self):
        Path(self.s['artifacts']['oe-gateway']['path']).write_bytes(b'edited')
        self.assertIn('K1', self.sib(self.s).by_rule())

    def test_structure_is_k9(self):
        self.assertEqual(release_cut.check(self.s, None).items,
                         [('K9', 'an arm64 sibling manifest is checked against its cut: --cut <rc2-cut-manifest.json>')])
        s = copy.deepcopy(self.s)
        s['artifacts']['oe-unknown'] = dict(s['artifacts']['oe-gateway'])
        s['artifacts']['oe-gateway']['origin'] = 'go-cross-build'
        s['artifacts']['aeronmd']['reported_sha'] = SHAS['cluster-tools']
        s['arch'] = 'amd64'
        texts = [t for r, t in self.sib(s).items if r == 'K9']
        self.assertIn('sibling.oe-unknown: not a C++ artifact of the cut, a published arm64 binary or a Go tool', texts)
        self.assertIn("sibling.arch must be arm64, got 'amd64'", texts)
        self.assertIn('sibling.aeronmd.reported_sha: an Aeron driver file carries the Aeron version, not a source sha', texts)
        self.assertTrue(any(t.startswith('sibling.oe-gateway: origin go-cross-build') for t in texts), texts)

    def test_cli(self):
        good = self.w.put('sibling.json', json.dumps(self.s).encode())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(release_cut.main(['check', str(good), '--cut', str(self.cut_path)]), 0)
        self.assertIn('ACCEPTED sibling.json', out.getvalue())
        bad = copy.deepcopy(self.s)
        bad['artifacts']['oe-gateway']['source_sha'] = '9' * 40
        badp = self.w.put('sibling-bad.json', json.dumps(bad).encode())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(release_cut.main(['check', str(badp), '--cut', str(self.cut_path)]), 1)
        print(out.getvalue(), end='')          # the refusal as printed (kept in the test log)
        self.assertIn('K11 arm64 set does not derive from the cut: oe-gateway\n', out.getvalue())
        self.assertIn('REFUSED sibling-bad.json: K11', out.getvalue())


def write_ae_member(state_root, member, frames, snapshot=False):
    base = Path(state_root) / 'state' / member / 'state'
    (base / 'cluster').mkdir(parents=True, exist_ok=True)
    (base / 'archive').mkdir(parents=True, exist_ok=True)
    entries = log_entry(0, 0, -1, 0)
    if snapshot:
        entries += log_entry(2, 0, 4096, 1, 0)
    (base / 'cluster' / 'recording.log').write_bytes(entries)
    data = b''.join(data_frame(p, term_offset=i * 32) for i, p in enumerate(frames))
    (base / 'archive' / '0-0.rec').write_bytes(data + b'\0' * 256)
    (base / 'archive' / '2-0.rec').write_bytes(data_frame(core_config_payload(1, 999)))     # a snapshot recording: not walked


class LogReaderTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.root = Path(self.temp.name)
        self.schema = self.root / 'money-schema.xml'; self.schema.write_bytes(MONEY_SCHEMA)

    def tearDown(self):
        self.temp.cleanup()

    def test_recording_log_entries_are_parsed(self):
        path = self.root / 'recording.log'
        path.write_bytes(log_entry(0, 0, -1, 0) + log_entry(1, 1, 13088, 1, 0) + log_entry(2, 1, 13088, 1 | (1 << 31), -1))
        entries = release_cut.recording_log(path)
        self.assertEqual([e['type'] for e in entries], ['TERM', 'SNAPSHOT', 'SNAPSHOT'])
        self.assertEqual([e['valid'] for e in entries], [True, True, False])
        self.assertEqual(entries[1]['log_position'], 13088)
        self.assertEqual(release_cut.snapshot_count(path), 1)
        path.write_bytes(b'\0' * 65)
        with self.assertRaisesRegex(ValueError, 'not a whole number of 64-byte entries'):
            release_cut.recording_log(path)

    def test_genesis_reader_walks_the_log_recording_of_every_member(self):
        for m in ('ae0', 'ae1', 'ae2'):
            write_ae_member(self.root, m, [b'\0' * 40] + [core_config_payload(v, GID) for v in (1, 2, 3)], snapshot=True)
        out = release_cut.genesis_reader(self.root, self.schema)
        self.assertEqual(out['genesis_id'], GID)
        self.assertTrue(out['equal'])
        self.assertEqual([f['configVersion'] for f in out['members']['ae1']['frames']], [1, 2, 3])
        self.assertEqual(out['members']['ae0']['recordings'], [0])      # the snapshot recording 2 is not walked

    def test_genesis_reader_reassembles_fragments_and_reports_a_refused_new_id(self):
        whole = core_config_payload(1, GID)
        frames = data_frame(whole[:20], flags=0x80) + data_frame(whole[20:], flags=0x40, term_offset=64)
        frames += data_frame(core_config_payload(1, GID + 2), term_offset=192)
        for m in ('ae0', 'ae1', 'ae2'):
            write_ae_member(self.root, m, [])
            (self.root / 'state' / m / 'state' / 'archive' / '0-0.rec').write_bytes(frames)
        out = release_cut.genesis_reader(self.root, self.schema)
        self.assertEqual(out['genesis_id'], GID)                          # the first CoreConfig 1 recorded the id
        self.assertEqual(out['other_ids_in_log'], [GID + 2])

    def test_genesis_reader_without_frames_is_not_observable(self):
        for m in ('ae0', 'ae1', 'ae2'):
            write_ae_member(self.root, m, [b'\0' * 40])
        out = release_cut.genesis_reader(self.root, self.schema)
        self.assertIsNone(out['genesis_id'])
        self.assertEqual(out['status'], 'not observable')

    def test_a_frame_of_another_money_schema_version_is_refused(self):
        """A cut is one wire version: a CoreConfig of another version in the log (a v7 producer before a v8 core) is refused,
        never decoded with the cut's layout."""
        for m in ('ae0', 'ae1', 'ae2'):
            write_ae_member(self.root, m, [core_config_payload(1, GID), core_config_payload(2, GID, schema_version=6)])
        with self.assertRaisesRegex(ValueError, 'CoreConfig of money schema version 6, the cut.s schema is version 7'):
            release_cut.genesis_reader(self.root, self.schema)

    def test_the_money_schema_is_read_with_its_required_version(self):
        self.assertEqual(release_cut.load_money_schema(self.schema, 7).version, 7)
        with self.assertRaisesRegex(ValueError, 'schema 2 is version 7, not the required version 8'):
            release_cut.load_money_schema(self.schema, 8)
        jar = self.root / 'core.jar'
        jar.write_bytes(jar_bytes({'sbe/money-schema.xml': MONEY_SCHEMA}))
        with self.assertRaisesRegex(ValueError, 'not the required version 8'):
            release_cut.load_money_schema(jar, 8)
        self.assertEqual(release_cut.load_money_schema(jar).version, 7)

    def test_members_that_disagree_are_not_equal(self):
        write_ae_member(self.root, 'ae0', [core_config_payload(1, GID)])
        write_ae_member(self.root, 'ae1', [core_config_payload(1, GID)])
        write_ae_member(self.root, 'ae2', [core_config_payload(1, GID + 4)])
        out = release_cut.genesis_reader(self.root, self.schema)
        self.assertFalse(out['equal'])
        self.assertIsNone(out['genesis_id'])


def audit_manifest(directory):
    def art(name, data):
        p = Path(directory) / name; p.write_bytes(data)
        return {'path': str(p), 'sha256': h(data), 'source_sha': 'd' * 40}
    m = {'schema_version': 2, 'run_id': 'rc2-000000000001', 'manifest_kind': 's17-ext',
         'artifacts': {'me': art('me.jar', b'me'), 'ae': art('ae.jar', b'ae'), 'projector': art('projector.jar', b'pj'),
                       'forwarder': dict(art('fwd', b'fwd'), driver='external', libs={'aeronmd': {'path': '', 'sha256': h(b'md')}}),
                       'forwarder_b': dict(art('fwdb', b'fwdb'), driver='external', libs={'aeronmd': {'path': '', 'sha256': h(b'md')}}),
                       'bridge': dict(art('br', b'br'), driver='external', libs={'aeronmd': {'path': '', 'sha256': h(b'md')}}),
                       'bridge_b': None, 'shadow': None},
         'slot_artifacts': {'fwd0': 'forwarder', 'fwd1': 'forwarder', 'bridge0': 'bridge', 'bridge1': 'bridge', 'shadow0': None},
         'engine_driver': 'external', 'engine_libs': {'aeronmd': {'path': '', 'sha256': h(b'md')}},
         'projector_driver': 'external', 'projector_libs': {'aeronmd': {'path': '', 'sha256': h(b'md')}},
         'probe_libs': {'aeronmd': {'path': '', 'sha256': h(b'probe-md')}}}
    return m


def listing_for(m, overrides=None, drop=(), extra=()):
    """A recorded process listing equal to the manifest (the unit-test input of the audit)."""
    expected = release_cut.audit_expected(m)
    procs = []
    for role, files in sorted(expected.items()):
        if role in drop:
            procs.append({'role': role, 'running': False, 'files': {}})
            continue
        row = {'role': role, 'running': True, 'ready': True, 'files': {f['path']: f['sha256'] for f in files['files']}}
        if files.get('build'):
            row['build'] = files['build']
        if files.get('aeron_version_of'):
            row['aeron_version'] = '1.53.1'
        procs.append(row)
    for role, path, sha in (overrides or []):
        row = next(p for p in procs if p['role'] == role)
        row['files'][path] = sha
    procs += list(extra)
    return {'source': 'unit test', 'processes': procs}


class AuditTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.m = audit_manifest(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def audit(self, listing, **kw):
        return release_cut.audit_check(listing, self.m, aeron_version='1.53.1', **kw)

    def test_a_listing_equal_to_the_manifest_passes(self):
        report = self.audit(listing_for(self.m))
        self.assertEqual(report['status'], 'OK', report['findings'])
        self.assertEqual(report['members_up'], {'me': 3, 'ae': 3})

    def test_red_a_slot_replaced_by_a_binary_not_in_the_manifest(self):
        report = self.audit(listing_for(self.m, [('fwd1', '/artifacts/forwarder/bin', 'f' * 64)]))
        self.assertEqual(report['status'], 'REFUSED')
        self.assertIn('fwd1: /artifacts/forwarder/bin sha256 ffffffffffff', ' '.join(report['findings']))

    def test_the_declared_swap_pair_is_accepted_in_its_window_only(self):
        listing = listing_for(self.m, [('fwd0', '/artifacts/forwarder/bin', self.m['artifacts']['forwarder_b']['sha256'])])
        self.assertEqual(self.audit(listing)['status'], 'REFUSED')
        self.assertEqual(self.audit(listing, swap={'fwd0': ('forwarder', 'forwarder_b')})['status'], 'OK')
        # a replace_slot recorded in the registry names the slot's new artifact
        reg = {'slot_override': {'fwd0': 'forwarder_b'}}
        listing2 = listing_for(self.m)
        row = next(p for p in listing2['processes'] if p['role'] == 'fwd0')
        row['files'] = {'/artifacts/forwarder_b/bin': self.m['artifacts']['forwarder_b']['sha256'],
                        '/artifacts/forwarder_b/aeronmd': h(b'md')}
        self.assertEqual(release_cut.audit_check(listing2, self.m, registry=reg, aeron_version='1.53.1')['status'], 'OK')

    def test_the_declared_replacement_pair_answers_only_in_its_window(self):
        """During a declared swap window either side of the pair may answer (its bytes and its /health.build); outside the
        window the replacement is a foreign binary."""
        a = self.m['artifacts']
        listing = listing_for(self.m)
        swapped = copy.deepcopy(listing)
        row = next(p for p in swapped['processes'] if p['role'] == 'fwd0')
        row.update(build=a['forwarder_b']['source_sha'], files=dict(row['files'], **{
            '/artifacts/forwarder/bin': a['forwarder_b']['sha256']}))
        self.assertEqual(self.audit(swapped, swap={'fwd0': ('forwarder', 'forwarder_b')})['status'], 'OK')
        self.assertEqual(self.audit(swapped)['status'], 'REFUSED')

    def test_red_a_host_aeronmd_of_another_version(self):
        listing = listing_for(self.m)
        next(p for p in listing['processes'] if p['role'] == 'probe')['aeron_version'] = '1.53.0'
        report = self.audit(listing)
        self.assertEqual(report['status'], 'REFUSED')
        self.assertIn('probe: aeronmd version 1.53.0, the cut substrate is 1.53.1', report['findings'])

    def test_red_cpp_build_differs_from_the_source_sha(self):
        listing = listing_for(self.m)
        next(p for p in listing['processes'] if p['role'] == 'bridge0')['build'] = 'e' * 40
        self.assertIn('bridge0: /health.build eeeeeeeeeeee', ' '.join(self.audit(listing)['findings']))

    def test_guarded_rows_name_the_foreign_member(self):
        tag = 't' * 64
        for row, role, path in (('02', 'me1', '/artifacts/me.jar'), ('11', 'ae2', '/artifacts/ae.jar'),
                                ('26', 'projector', '/artifacts/projector.jar'), ('41', 'ae0', '/artifacts/ae.jar'),
                                ('52', 'me2', '/artifacts/me.jar')):
            with self.subTest(row=row):
                report = self.audit(listing_for(self.m, [(role, path, tag)]))
                self.assertEqual(report['status'], 'REFUSED')
                text = ' '.join(report['findings'])
                self.assertIn(f'{role}: {path} sha256 tttttttttttt', text)
                if role[:2] in ('me', 'ae'):
                    self.assertIn(f'{role} differs from its peers', text)
        for row, name in (('22', 'assets-bridge'), ('24', 'oms-app')):
            with self.subTest(row=row):
                report = self.audit(listing_for(self.m, extra=[{'role': name, 'running': True, 'files': {}}]))
                self.assertIn(f'{name}: a process that is not on the manifest (retired artifact)', report['findings'])

    def test_started_only_names_the_roles_an_x_run_never_started(self):
        listing = listing_for(self.m)
        listing['processes'] = [p for p in listing['processes'] if p['role'][:2] in ('me', 'pr')]
        self.assertEqual(self.audit(listing)['status'], 'REFUSED')
        report = self.audit(listing, started_only=True)
        self.assertEqual(report['status'], 'OK', report['findings'])
        self.assertIn('ae0', report['not_started'])
        row = next(p for p in listing['processes'] if p['role'] == 'me1')
        row.update(running=False, files={'/artifacts/me.jar': 't' * 64}, exit_code=1)
        report = self.audit(listing, registry={'fault_targets': {'me1': {'reason': 'exited 1'}}}, started_only=True)
        self.assertIn('me1: /artifacts/me.jar sha256 tttttttttttt is not the manifest\'s', ' '.join(report['findings']))

    def test_a_stopped_member_is_named_and_counted(self):
        report = self.audit(listing_for(self.m, drop=('me0',)), registry={'fault_targets': {'me0': {'row_id': 1}}})
        self.assertEqual(report['status'], 'OK', report['findings'])
        self.assertEqual(report['members_up'], {'me': 2, 'ae': 3})
        self.assertEqual([(s['role'], s['registered_fault_target']) for s in report['stopped']], [('me0', True)])
        report = self.audit(listing_for(self.m, drop=('me0',)))
        self.assertEqual(report['status'], 'REFUSED')
        self.assertIn('me0: stopped and not a registered fault target', report['findings'])


class PrecheckTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.root = Path(self.temp.name) / 'fx'
        for m in ('me0', 'me1', 'me2', 'ae0', 'ae1', 'ae2'):
            (self.root / 'state' / m).mkdir(parents=True)

    def tearDown(self):
        self.temp.cleanup()

    def test_empty_roots_pass_and_list_what_the_forward_order_wipes(self):
        report = release_cut.precheck([self.root], pg_rows={})
        self.assertEqual(report['status'], 'CLEAN', report['refusals'])
        labels = {w['label'] for w in report['wipe_list']}
        self.assertEqual(labels, {'ME state', 'ME journal archive', 'AE state', 'AE archive (money journal)',
                                  'projection database rows'})

    def test_red_a_non_empty_me_journal_archive(self):
        p = self.root / 'state/me1/journal/node0/archive'; p.mkdir(parents=True); (p / '0-0.rec').write_bytes(b'x' * 10)
        report = release_cut.precheck([self.root], pg_rows={})
        self.assertEqual(report['status'], 'REFUSED')
        self.assertIn(f'ME journal archive not empty: {self.root}/state/me1/journal (1 file(s), 10 byte(s))', report['refusals'])

    def test_red_a_row_in_the_projection_database(self):
        report = release_cut.precheck([self.root], pg_rows={'money_journal_events': 1, 'empty': 0})
        self.assertIn('projection database holds 1 row(s) in money_journal_events', report['refusals'])
        self.assertEqual(release_cut.precheck([self.root])['status'], 'REFUSED')      # the database is never assumed empty

    def test_red_a_root_with_an_older_bare_snapshot(self):
        c = self.root / 'state/me0/state/cluster'; c.mkdir(parents=True)
        (c / 'recording.log').write_bytes(log_entry(0, 0, -1, 0) + log_entry(1, 0, 96, 1, 0))
        report = release_cut.precheck([self.root], pg_rows={})
        self.assertEqual(report['status'], 'REFUSED')
        self.assertIn(f'{self.root}/state/me0: recording.log lists 1 snapshot(s); an older bare snapshot (row 51) is '
                      'unsupported: archive it and wipe', report['refusals'])

    def test_a_fresh_root_is_clean_and_a_missing_one_refused(self):
        fresh = Path(self.temp.name) / 'fresh'; fresh.mkdir()
        self.assertEqual(release_cut.precheck([fresh], pg_rows={})['status'], 'CLEAN')
        self.assertIn(f'{fresh}x: state root not found', release_cut.precheck([Path(str(fresh) + 'x')], pg_rows={})['refusals'])

    def test_red_a_non_empty_host_aeronmd_dir(self):
        d = Path(self.temp.name) / 'aeron'; d.mkdir(); (d / 'cnc.dat').write_bytes(b'c')
        report = release_cut.precheck([self.root], pg_rows={}, aeron_dirs=[d])
        self.assertIn(f'host aeronmd dir not empty: {d}', report['refusals'])


ME_JOURNAL = Path(__file__).resolve().parent / 'schemas' / 'me-journal-schema-4.xml'


def record5(gid, behavior=2, source='me0', capacity=100000, wire=15, schema_version=3):
    block = struct.pack('<qqqIIIHB', 1, gid, 1472, 1, behavior, capacity, wire, 0)
    frame = struct.pack('<HHHH', len(block), 5, 4, schema_version) + block
    return '\n'.join([json.dumps({'kind': 'recording', 'source': source, 'recording': 0, 'start': 0, 'stop': 96, 'active': True}),
                      json.dumps({'kind': 'frame', 'source': source, 'recording': 0, 'position': 96, 'fragmented': False,
                                  'hex': frame.hex()}),
                      json.dumps({'kind': 'end', 'source': source, 'recordings': 1, 'frames': 1})]) + '\n'


class RunDir:
    """A minimal genesis run dir with the layout of a real core run (result.json -> state_root, owner.json, commands.jsonl
    and its logs, core-requests.jsonl, the tap rows, the AE archive recordings) plus the audit report."""

    def __init__(self, root, gid=GID):
        self.base = Path(root); self.run = self.base / 'run'; self.state = self.base / 'fx'
        self.run.mkdir(parents=True); (self.state / 'logs').mkdir(parents=True); (self.state / 'state/probe').mkdir(parents=True)
        jar = self.base / 'ae.jar'
        jar.write_bytes(jar_bytes({'sbe/money-schema.xml': MONEY_SCHEMA}))
        self.manifest = {'schema_version': 2, 'run_id': 'rc2-000000000001', 'manifest_kind': 's17-ext', 'seed': GID - 1,
                         'artifacts': {'ae': {'path': str(jar), 'sha256': h(jar.read_bytes())}}, 'cut_id': None}
        (self.run / 'manifest.json').write_text(json.dumps(self.manifest))
        (self.run / 'result.json').write_text(json.dumps({'status': 'PASS', 'state_root': str(self.state)}))
        t0 = 1_793_726_196_000_000_000
        phases = {'genesis_snapshot_ns': t0 + 1, 'tap_started_ns': t0 + 2, 'me_genesis_ns': t0 + 3, 'bridges_ready_ns': t0 + 4,
                  'core_bound_ns': t0 + 5, 'first_deposit_ns': t0 + 6, 'funded_ns': t0 + 7, 'forwarders_ready_ns': t0 + 9 * 10**9}
        self.owner = {'run_id': 'rc2-000000000001', 'boot': {'phases': phases},
                      'lives': {'1': {'me': {'genesis_id': hex(gid)}, 'core': {'genesis_id': hex(gid)}}},
                      'genesis': {'genesis_id': hex(gid), 'ledger_capacity': 100000, 'life': 1},
                      'tap': {'path': str(self.state / 'state/probe/tap-life1.jsonl')}, 'fault_targets': {}}
        self.owner['genesis']['derivation'] = {'rule': core_contracts.GENESIS_DERIVATION, 'run_id': 'rc2-000000000001'}
        self.commands = []
        self.command(['ItCoreDriver', 'genesis', '/dev/shm/probe-aeron', 'x', hex(gid)], 0,
                     'CoreConfig 1 result 3\nGLOBAL OPEN (bound through the bridge)\n')
        for m in ('me0', 'me1', 'me2'):
            self.command(['JournalProbe', 'dump', f'source={m}'], 0, record5(gid, source=m))
        self.requests = [{'verb': 'money-dump', 'reply': {'meEpoch': 0, 'lastAppliedJournalSeq': 0}, 'at_ns': t0},
                         {'verb': 'money-dump', 'reply': {'meEpoch': gid, 'lastAppliedJournalSeq': 1, 'journalEnabled': True},
                          'at_ns': t0 + 8}]
        self.tap = [{'tap': 'admission', 'row': {'market': 0, 'state': 'SUSPENDED', 'reason': 'GENESIS', 'log_position': 6304,
                                                 'at_us': t0 // 10**3 + 1_000_000}},
                    {'tap': 'admission', 'row': {'market': 0, 'state': 'OPEN', 'reason': 'ADMIN', 'log_position': 90912,
                                                 'at_us': t0 // 10**3 + 5_000_000}}]
        for m in ('ae0', 'ae1', 'ae2'):
            write_ae_member(self.state, m, [core_config_payload(1, gid)])
        self.audit = {'status': 'OK', 'findings': [], 'members_up': {'me': 3, 'ae': 3}, 'stopped': []}
        self.write()

    def command(self, argv, code, output):
        n = len(self.commands)
        log = self.state / 'logs' / f'command-{n:05d}.log'
        log.write_text(output)
        self.commands.append({'argv': ['docker', 'exec', '-i', 'cid', 'java', '-cp', 'x', *argv], 'exit_code': code,
                              'output': str(log), 'accepted_exit_codes': [0]})

    def write(self):
        (self.state / 'owner.json').write_text(json.dumps(self.owner))
        (self.state / 'commands.jsonl').write_text(''.join(json.dumps(c) + '\n' for c in self.commands))
        (self.state / 'core-requests.jsonl').write_text(''.join(json.dumps(r) + '\n' for r in self.requests))
        (self.state / 'state/probe/tap-life1.jsonl').write_text(''.join(json.dumps(r) + '\n' for r in self.tap))
        (self.run / 'audit.json').write_text(json.dumps(self.audit))


class ActivationRecordTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.d = RunDir(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def record(self):
        return release_cut.activation_record(self.d.run, journal_schema=ME_JOURNAL)

    def refused(self, text, status='REFUSED'):
        rec = self.record()
        self.assertEqual(rec['status'], status, rec['refusals'])
        self.assertTrue(any(text in r for r in rec['refusals']), rec['refusals'])
        return rec

    def test_the_unedited_run_dir_reads_ok_from_three_sources(self):
        rec = self.record()
        self.assertEqual(rec['status'], 'OK', rec['refusals'])
        self.assertEqual(rec['me']['genesisId'], GID)
        self.assertEqual(rec['core']['genesisId'], GID)
        self.assertEqual(rec['core']['bound_epoch'], GID)
        self.assertEqual(len({rec['sources'][k] for k in ('me_genesis_id', 'core_genesis_id', 'core_bound_epoch')}), 3)
        self.assertEqual(rec['me']['record5'], {'journal_seq': 1, 'behavior_version': 2, 'ledger_capacity': 100000,
                                                'max_wire_version': 15, 'decision': 'FRESH'})
        self.assertEqual(rec['core']['config_sequence'], [[1, 'ADOPTED']])
        self.assertEqual(rec['gate'], [['SUSPENDED', 'GENESIS', 6304], ['OPEN', 'ADMIN', 90912]])
        self.assertEqual(rec['members_up'], {'me': 3, 'ae': 3})
        with contextlib.redirect_stdout(io.StringIO()):
            out = release_cut.main(['activation-record', str(self.d.run), '--journal-schema', str(ME_JOURNAL)])
        self.assertEqual(out, 0)
        self.assertEqual(json.loads((self.d.run / 'rc2-activation-record.json').read_text())['status'], 'OK')

    def test_red_1_me_and_core_genesis_ids_differ(self):
        for m in ('ae0', 'ae1', 'ae2'):
            write_ae_member(self.d.state, m, [core_config_payload(1, GID + 2)])
        self.refused(f'core genesisId {GID + 2} != ME genesisId {GID}')

    def test_red_2_record_5_at_behaviour_1(self):
        self.d.commands[1]['output'] and Path(self.d.commands[1]['output']).write_text(record5(GID, behavior=1))
        self.refused('ME record 5 on me0: behaviorVersion 1, the activation needs 2')

    def test_red_3_the_genesis_coreconfig_refused(self):
        Path(self.d.commands[0]['output']).write_text('CoreConfig 1 result 2\n')
        self.d.commands[0]['exit_code'] = 1; self.d.write()
        self.refused("CoreConfig 1 not accepted (refused: [[1, 'REJECTED']])", status='ABORTED')

    def test_red_9_record_5_of_journal_schema_version_1(self):
        Path(self.d.commands[1]['output']).write_text(record5(GID, schema_version=1))
        self.refused('ME record 5 on me0: schema 4 version 1 is not the pinned version 3')

    def test_red_4_gate_never_open_admin(self):
        self.d.tap = self.d.tap[:1]; self.d.write()
        self.refused('the gate never reached [OPEN, ADMIN]', status='INCOMPLETE')

    def test_red_5_a_forwarder_ready_before_the_gate_opened(self):
        self.d.owner['boot']['phases']['forwarders_ready_ns'] = self.d.tap[1]['row']['at_us'] * 10**3 - 10**9
        self.d.write()
        self.refused('forwarders ready before the gate opened')

    def test_red_6_run_evidence_missing(self):
        (self.d.state / 'core-requests.jsonl').unlink()
        self.refused('run evidence missing: ' + str(self.d.state / 'core-requests.jsonl'))

    def test_red_7_bound_epoch_differs_from_record_5(self):
        self.d.requests[1]['reply']['meEpoch'] = GID + 2; self.d.write()
        self.refused(f'core bound epoch {GID + 2} != ME record 5 meEpoch {GID}')

    def test_red_8_members_up_below_three_without_an_audit_line(self):
        self.d.audit['members_up'] = {'me': 2, 'ae': 3}; self.d.write()
        self.refused('members_up me 2/3 but the audit names no stopped me member')
        self.d.audit['stopped'] = [{'role': 'me0', 'registered_fault_target': True}]; self.d.write()
        rec = self.record()
        self.assertEqual(rec['status'], 'OK', rec['refusals'])          # the X-A1 shape
        self.assertEqual(rec['members_up'], {'me': 2, 'ae': 3})

    def test_red_9_core_genesis_id_from_the_same_source_as_the_me(self):
        rec = self.record()
        rec['sources']['core_genesis_id'] = rec['sources']['me_genesis_id']
        self.assertIn('core genesisId and ME genesisId read from one source (' + rec['sources']['me_genesis_id'] + ')',
                      release_cut.check_record(rec))

    def test_no_core_frame_reads_not_observable_and_never_ok(self):
        for m in ('ae0', 'ae1', 'ae2'):
            write_ae_member(self.d.state, m, [b'\0' * 40])
        rec = self.record()
        self.assertEqual(rec['core']['genesisId'], 'not observable')
        self.assertNotEqual(rec['status'], 'OK')

    def test_the_record_carries_the_derived_id_and_refuses_another(self):
        import core_contracts
        rid = self.d.manifest['run_id']
        gid = int(core_contracts.derive_genesis_id(rid), 16)
        d = RunDir(Path(self.temp.name) / 'derived', gid=gid)
        d.owner['genesis']['derivation'] = {'rule': core_contracts.GENESIS_DERIVATION, 'run_id': rid}; d.write()
        rec = release_cut.activation_record(d.run, journal_schema=ME_JOURNAL)
        self.assertEqual(rec['status'], 'OK', rec['refusals'])
        self.assertEqual(rec['genesis_id_derivation'], {'rule': core_contracts.GENESIS_DERIVATION, 'run_id': rid,
                                                        'derived': gid, 'equal': True})
        d.owner['genesis']['derivation']['run_id'] = 'rc2-ffffffffffff'; d.write()
        rec = release_cut.activation_record(d.run, journal_schema=ME_JOURNAL)
        self.assertIn(f'the run_id rc2-ffffffffffff is not the run\'s {rid}', ' '.join(rec['refusals']))
        d.owner['genesis']['derivation']['run_id'] = rid; d.write()
        (d.run / 'manifest.json').write_text(json.dumps(dict(d.manifest, run_id='rc2-000000000002')))
        rec = release_cut.activation_record(d.run, journal_schema=ME_JOURNAL)
        self.assertEqual(rec['status'], 'REFUSED')

    def two_lives(self, d, gid2=None, capture=True, boundary=True):
        """The A04 regenesis shape on a RunDir: life 1 as built, then regenesis('me') (boundary, ME wiped, a life-2 record 5),
        regenesis('core') (boundary, the life-1 core reader captured before the AE wipe, life-2 CoreConfig frames, life-2
        genesis tool, money-dump, tap, phases, audit-life2.json)."""
        rid = d.manifest['run_id']
        gid1 = int(core_contracts.derive_genesis_id(rid, 1), 16)
        gid2 = int(core_contracts.derive_genesis_id(rid, 2), 16) if gid2 is None else gid2
        t0 = 1_793_726_196_000_000_000 + 600 * 10**9
        lives = d.owner['lives']
        lives['2'] = {'me': {'genesis_id': hex(gid2)}}
        if boundary:
            lives['2']['evidence_from'] = {'me': {'commands': len(d.commands), 'core_requests': len(d.requests)}}
        for m in ('me0', 'me1', 'me2'):
            d.command(['JournalProbe', 'dump', f'source={m}'], 0, record5(gid2, source=m))
        d.requests.append({'verb': 'money-dump', 'reply': {'meEpoch': gid1, 'lastAppliedJournalSeq': 40}, 'at_ns': t0})
        if boundary:
            lives['2']['evidence_from']['core'] = {'commands': len(d.commands), 'core_requests': len(d.requests)}
        lives['1']['records'] = {'genesis': copy.deepcopy(d.owner['genesis']), 'tap': copy.deepcopy(d.owner['tap'])}
        lives['1']['tap'] = copy.deepcopy(d.owner['tap'])
        if capture:
            reader = release_cut.genesis_reader(d.state, release_cut.load_money_schema(d.manifest['artifacts']['ae']['path']))
            path = d.state / 'core-genesis-life1.json'; path.write_text(json.dumps(reader))
            lives['1']['core_genesis_reader'] = {'path': str(path), 'sha256': h(path.read_bytes())}
        for m in ('ae0', 'ae1', 'ae2'):                    # the AE wipe: life 2's frames only
            write_ae_member(d.state, m, [core_config_payload(1, gid2)])
        lives['2']['core'] = {'genesis_id': hex(gid2)}
        d.command(['ItCoreDriver', 'genesis', '/dev/shm/probe-aeron', 'x', hex(gid2)], 0,
                  'CoreConfig 1 result 3\nGLOBAL OPEN (bound through the bridge)\n')
        d.requests.append({'verb': 'money-dump', 'reply': {'meEpoch': gid2, 'lastAppliedJournalSeq': 1}, 'at_ns': t0 + 8})
        tap2 = d.state / 'state/probe/tap-life2.jsonl'
        tap2.write_text(''.join(json.dumps({'tap': 'admission', 'row': {'market': 0, 'state': s, 'reason': r, 'log_position': p,
                                                                     'at_us': t0 // 10**3 + k * 1_000_000}}) + '\n'
                                for k, (s, r, p) in enumerate((('SUSPENDED', 'GENESIS', 6304), ('OPEN', 'ADMIN', 9000)), 1)))
        lives['2']['tap'] = {'path': str(tap2)}
        d.owner['tap'] = {'path': str(tap2)}
        d.owner['boot']['lives'] = {'2': {'phases': {'genesis_snapshot_ns': t0 + 1, 'tap_started_ns': t0 + 2,
                                                     'bridges_ready_ns': t0 + 4, 'core_bound_ns': t0 + 5,
                                                     'first_deposit_ns': t0 + 6, 'funded_ns': t0 + 7,
                                                     'forwarders_ready_ns': t0 + 9 * 10**9}}}
        d.owner['genesis'] = {'genesis_id': hex(gid2), 'ledger_capacity': 100000, 'life': 2,
                              'derivation': {'rule': core_contracts.GENESIS_DERIVATION, 'run_id': rid}}
        d.write()
        (d.run / 'audit-life2.json').write_text(json.dumps(d.audit))
        return gid1, gid2

    def test_a_regenesis_run_gets_one_final_record_per_life(self):
        """RED 5d0339f: entry 10 (s17-ext a04-regenesis) wrote ONE record, life 1, REFUSED 3/3:
        'genesisId derivation missing' (owner.genesis was life 2's, written without the derivation) and 'core genesisId
        ...141 != ME genesisId ...139' (the core id read from the life-2 AE, the ME id from the first, life-1, dump). A04 has
        two lives with two ids by design: one final record per life, each from that life's evidence."""
        rid = 'rc2-000000000001'
        d = RunDir(Path(self.temp.name) / 'regen', gid=int(core_contracts.derive_genesis_id(rid, 1), 16))
        gid1, gid2 = self.two_lives(d)
        life1 = release_cut.activation_record(d.run, journal_schema=ME_JOURNAL)        # the nightly call: life 1, from the run dir
        self.assertEqual(life1['status'], 'OK', life1['refusals'])
        self.assertEqual(life1['core']['genesisId'], gid1)
        recs = release_cut.write_activation_records(d.run, journal_schema=ME_JOURNAL)
        self.assertEqual([(r['life'], p.name) for r, p in recs],
                         [(1, 'rc2-activation-record.json'), (2, 'rc2-activation-record-life2.json')])
        for rec, _ in recs:
            with self.subTest(life=rec['life']):
                self.assertEqual(rec['status'], 'OK', rec['refusals'])
        (r1, _), (r2, _) = recs
        self.assertEqual((r1['me']['genesisId'], r1['core']['genesisId'], r1['core']['bound_epoch']), (gid1, gid1, gid1))
        self.assertEqual((r2['me']['genesisId'], r2['core']['genesisId'], r2['core']['bound_epoch']), (gid2, gid2, gid2))
        self.assertEqual(r2['core']['config_sequence'], [[1, 'ADOPTED']])
        self.assertEqual(release_cut.check_record_set([r1, r2]), [])
        self.assertTrue((d.run / 'rc2-activation-record-life2.json').is_file())

    def test_a_config_past_the_genesis_record_is_not_a_set_difference(self):
        def rec(seq):
            return {'core': {'config_sequence': [[v, 'ADOPTED' if v == 1 else 'ACCEPTED'] for v in seq]}}
        self.assertEqual(release_cut.check_record_set([rec([1]), rec([1, 2])]), [])
        self.assertIn('CoreConfig acceptance differs', ' '.join(release_cut.check_record_set([rec([1]), rec([])])))
        refused = {'core': {'config_sequence': [[1, 'REFUSED']]}}
        self.assertIn('CoreConfig acceptance differs', ' '.join(release_cut.check_record_set([rec([1, 2]), refused])))

    def test_a_regenesis_without_its_life_evidence_is_refused(self):
        rid = 'rc2-000000000001'
        g1 = int(core_contracts.derive_genesis_id(rid, 1), 16)
        cases = {'no boundary': dict(boundary=False), 'life 1 core id not captured before the wipe': dict(capture=False),
                 'life 2 reuses the life 1 id': dict(gid2=g1)}
        texts = {'no boundary': 'life 2 has no me evidence boundary', 'life 1 core id not captured before the wipe':
                 'core genesisId of life 1 was not captured before the AE wipe',
                 'life 2 reuses the life 1 id': 'ME genesisId'}
        for why, kw in cases.items():
            with self.subTest(why=why):
                d = RunDir(Path(self.temp.name) / why.replace(' ', '-'), gid=g1)
                self.two_lives(d, **kw)
                recs = [r for r, _ in release_cut.write_activation_records(d.run, journal_schema=ME_JOURNAL)]
                bad = [r for r in recs if r['status'] != 'OK']
                self.assertTrue(bad, [r['refusals'] for r in recs])
                self.assertTrue(any(texts[why] in t for r in bad for t in r['refusals']), [r['refusals'] for r in recs])
                if why == 'life 2 reuses the life 1 id':
                    self.assertIn('repeats across genesis runs', ' '.join(release_cut.check_record_set(recs)))

    def test_a_single_life_run_keeps_one_record(self):
        recs = release_cut.write_activation_records(self.d.run, journal_schema=ME_JOURNAL)
        self.assertEqual([(r['life'], r['status'], p.name) for r, p in recs], [(1, 'OK', 'rc2-activation-record.json')])

    def test_a_repeated_genesis_id_across_records_is_refused(self):
        rec = self.record()
        self.assertEqual(release_cut.check_record_set([rec]), [])
        self.assertIn(f'genesisId {GID} repeats across genesis runs', ' '.join(release_cut.check_record_set([rec, dict(rec)])))


if __name__ == '__main__':
    unittest.main()
