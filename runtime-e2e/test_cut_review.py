# SPDX-License-Identifier: Apache-2.0
"""Independent review of the cut checker and its scenarios: one RED per blocker or fix. Each test feeds the wrong
input the review showed passing and asserts it is refused (or judged) now. No Docker."""
import copy
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import types
import unittest
from unittest import mock

from contracts import Inconclusive, Violation
import core_contracts
import release_cut
import test_release_cut as T
import activation



def checker(world):
    return lambda m, cls=None, rules=release_cut.RULES: release_cut.check(m, cls=cls, rules=rules)


class CutBase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.w = T.World(self.temp.name)
        self.check = checker(self.w)
        patch = mock.patch.object(release_cut, 'git_blob', self.w.blob); patch.start(); self.addCleanup(patch.stop)

    def tearDown(self):
        self.temp.cleanup()


# ------------------------------------------------------------------ the harness is tied to the cut

class HarnessTiedToTheCutTest(CutBase):
    def test_harness_commit_must_be_repos_tools(self):
        m = copy.deepcopy(self.w.m); m['harness_commit'] = 'f' * 40
        self.assertIn('K4', self.check(m).by_rule())
        self.assertTrue(any('harness_commit' in t and 'repos.tools' in t for _, t in self.check(m).items))

    def test_a_stale_probe_source_is_refused(self):
        m = copy.deepcopy(self.w.m)
        with mock.patch.object(release_cut, 'git_blob', lambda repo, commit, rel: b'a newer CoreProbe.java'):
            items = self.check(m).items
        self.assertTrue(any(rule == 'K4' and 'harness.core_probe' in t and 'at harness_commit' in t for rule, t in items), items)

    def test_a_derived_manifest_on_another_or_dirty_harness_is_refused(self):
        fx = T.FixtureManifestTest.fixture(types.SimpleNamespace(w=self.w))
        fx.update(harness_commit=self.w.m['harness_commit'], harness_dirty=False)
        self.assertEqual(release_cut.check(fx, self.w.m, 'rig').items, [])
        for edit, text in (({'harness_commit': 'f' * 40}, 'is not the cut\'s harness_commit'),
                           ({'harness_dirty': True}, 'dirty harness')):
            bad = dict(fx, **edit)
            found = release_cut.check(bad, self.w.m, 'rig')
            self.assertTrue(any(text in t for _, t in found.items), found.items)
        waived = dict(fx, harness_commit='f' * 40, harness_dirty=True, harness_drift={'reason': 'smoke before the cut regeneration'})
        found = release_cut.check(waived, self.w.m, 'rig')
        self.assertEqual(found.items, [])
        self.assertTrue(found.waived)
        self.assertTrue(release_cut.check(waived, self.w.m, 'nightly').items)   # never on a night



# ------------------------------------------------------------------ K4 rebuild-equal, K8 from the jars

class RebuildEqualNeedsTwoBuildsTest(CutBase):
    def test_one_file_listed_twice_is_not_two_builds(self):
        m = copy.deepcopy(self.w.m)
        name = T.CLUSTER
        path = m['artifacts'][name]['path']
        self.w.record[name] = [{'repo': 'core', 'source_sha': T.SHAS['core'], 'path': path,
                                'sha256': m['artifacts'][name]['sha256']}] * 2
        self.w.refresh_record(m)
        found = self.check(m)
        self.assertTrue(any(r == 'K4' and name in t and 'distinct' in t for r, t in found.items), found.items)


class AeronVersionFromTheJarsTest(CutBase):
    def test_a_1_53_0_jar_under_a_1_53_1_substrate_is_refused(self):
        m = copy.deepcopy(self.w.m)
        name = T.CLUSTER
        data = T.engine_jar(name, aeron='1.53.0')
        p = self.w.put('artifacts/' + name, data)
        self.w.record[name] = []
        self.w.build(name, 'core', T.SHAS['core'], data, 2, tag='-old')
        self.w.refresh_record(m)
        m['artifacts'][name]['sha256'] = T.h(data)
        found = self.check(m)
        self.assertTrue(any(r == 'K8' and 'io/aeron/AeronVersion' in t and '1.53.0' in t for r, t in found.items), found.items)


# ------------------------------------------------------------------ the activation record

class RecordBase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        rid = 'rc2-000000000001'
        self.gid = int(core_contracts.derive_genesis_id(rid), 16)
        self.d = T.RunDir(self.temp.name, gid=self.gid)
        self.d.owner['genesis']['derivation'] = {'rule': core_contracts.GENESIS_DERIVATION, 'run_id': rid}
        self.d.write()

    def tearDown(self):
        self.temp.cleanup()

    def record(self):
        return release_cut.activation_record(self.d.run, journal_schema=T.ME_JOURNAL)


class IndependentSourcesTest(RecordBase):
    def test_sources_are_the_files_read(self):
        rec = self.record()
        self.assertEqual(rec['status'], 'OK', rec['refusals'])
        files = rec['sources']['files']
        self.assertTrue(files['me_genesis_id'] and files['core_genesis_id'] and files['core_bound_epoch'])
        self.assertTrue(all(p.endswith('.rec') for p in files['core_genesis_id']))
        bad = copy.deepcopy(rec); bad['sources']['files']['core_genesis_id'] = list(files['me_genesis_id'])
        self.assertTrue(any('read from one file' in t for t in release_cut.check_record(bad)))

    def test_the_records_cli_refuses_a_repeated_id_and_differing_invariants(self):
        r1 = self.record()
        a, b = Path(self.temp.name) / 'a.json', Path(self.temp.name) / 'b.json'
        a.write_text(json.dumps(r1)); b.write_text(json.dumps(r1))
        import contextlib, io
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = release_cut.main(['activation-records', str(a), str(b)])
        self.assertEqual(code, 1)
        self.assertIn('repeats across genesis runs', out.getvalue())
        r2 = copy.deepcopy(r1); r2['me']['genesisId'] = r1['me']['genesisId'] + 2; r2['me']['record5']['max_wire_version'] = 11
        self.assertIn('max_wire_version', ' '.join(release_cut.check_record_set([r1, r2])))


class AppliedCoreConfigTest(RecordBase):
    def test_a_refused_coreconfig_1_with_another_id_does_not_win(self):
        for m in ('ae0', 'ae1', 'ae2'):
            T.write_ae_member(self.d.state, m, [T.core_config_payload(1, self.gid + 6)] +
                              [T.core_config_payload(1, self.gid)])
        self.d.requests.insert(0, {'verb': 'core-config', 'args': {'version': 1},
                                   'reply': {'replies': [{'t': 'AdminAck', 'ref': 70, 'result': 'REJECTED', 'reason': 2,
                                                          'configVersion': 1}]}, 'at_ns': 1})
        self.d.write()
        rec = self.record()
        self.assertEqual(rec['core']['genesisId'], self.gid, rec['refusals'])
        self.assertIn('accepted', rec['sources']['core_genesis_id'])


class DerivationRequiredTest(RecordBase):
    def test_an_s17_run_without_the_derivation_is_refused(self):
        del self.d.owner['genesis']['derivation']; self.d.write()
        rec = self.record()
        self.assertEqual(rec['status'], 'REFUSED')
        self.assertTrue(any('genesisId derivation missing' in t for t in rec['refusals']), rec['refusals'])


# ------------------------------------------------------------------ nightly pin

class NightlyPinTest(unittest.TestCase):
    def setUp(self):
        import nightly
        self.nightly = nightly
        self.temp = tempfile.TemporaryDirectory(); self.dir = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def test_an_empty_commit_is_refused_in_plan_mode(self):
        with self.assertRaisesRegex(Violation, 'empty harness commit'):
            self.nightly.main_with(['--plan', str(self.dir / 'p.json'), '--evidence-root', str(self.dir / 'e'),
                                    '--harness-commit', ''], host=object())

    def test_the_cut_must_name_the_pinned_harness(self):
        cut = self.dir / 'cut.json'
        cut.write_text(json.dumps({'cut_id': 'rc2-cut-9', 'harness_commit': 'a' * 40}))
        ident = self.nightly.cut_identity(cut, 'a' * 40)
        self.assertEqual((ident['cut_id'], ident['sha256']), ('rc2-cut-9', hashlib.sha256(cut.read_bytes()).hexdigest()))
        with self.assertRaisesRegex(Violation, 'the cut names harness_commit'):
            self.nightly.cut_identity(cut, 'b' * 40)

    def test_the_plans_and_the_cut_name_one_money_schema_version(self):
        """A plan names its wire; a cut whose core jar carries another money schema version is refused, so the nightly moves
        to a new wire with its cut in one change."""
        here = Path(self.nightly.__file__).parent
        versions = {n: self.nightly.plan_money_schema(json.loads((here / n).read_text()))
                    for n in ('nightly-cut.json', 'nightly-cut-embedded.json', 'nightly-cut-external.json', 'confirmation-cut.json')}
        # the cut's own number, which K6 holds to the pinned core commit: raising it moves the plans in the same change
        self.assertEqual(set(versions.values()), {release_cut.GENESIS_RECORD['core']['maxWireVersion']}, versions)
        with self.assertRaisesRegex(Violation, 'names no money_schema_version'):
            self.nightly.plan_money_schema({'entries': []})
        with self.assertRaisesRegex(Violation, 'names no money_schema_version'):
            self.nightly.plan_money_schema([{'kind': 's17', 'scenario': 'core-smoke'}])
        jar = self.dir / 'core-cluster.jar'
        jar.write_bytes(T.jar_bytes({'sbe/money-schema.xml': T.MONEY_SCHEMA}))          # a version 7 schema
        cut = self.dir / 'cut.json'
        cut.write_text(json.dumps({'schema': 'rc2-cut/2', 'cut_id': 'v7-cut', 'artifacts': {'core-cluster.jar': {'path': str(jar)}}}))
        self.assertEqual(self.nightly.cut_money_schema(cut, 7), 7)
        with self.assertRaisesRegex(Violation, 'v7-cut does not carry the plan.s money schema version 8'):
            self.nightly.cut_money_schema(cut, 8)
        cut.write_text(json.dumps({'schema': 'rc2-cut/2', 'cut_id': 'empty', 'artifacts': {}}))
        with self.assertRaisesRegex(Violation, 'names no readable core-cluster.jar'):
            self.nightly.cut_money_schema(cut, 8)

    def test_the_plan_is_the_one_at_the_pinned_commit(self):
        harness = self.dir / 'harness-x' / 'runtime-e2e'; harness.mkdir(parents=True)
        (harness / 'nightly-cut.json').write_text('{"entries": []}')
        mine = self.dir / 'nightly-cut.json'; mine.write_text('{"entries": [1]}')
        with self.assertRaisesRegex(Violation, 'not the plan at the pinned commit'):
            self.nightly.pinned_plan(mine, harness)
        mine.write_text('{"entries": []}')
        self.assertEqual(self.nightly.pinned_plan(mine, harness), harness / 'nightly-cut.json')

    def test_the_launcher_re_execs_with_the_tools_repo(self):
        execs = []
        subprocess.run(['git', '-C', str(self.dir), 'init', '-q'], check=True)   # A git work tree
        harness = self.dir / 'h' / 'runtime-e2e'; harness.mkdir(parents=True)
        with mock.patch.object(self.nightly, 'prepare_harness', lambda repo, commit, root: harness.parent), \
                mock.patch.object(self.nightly.os, 'execv', lambda exe, argv: execs.append(argv)), \
                mock.patch.object(self.nightly, 'cut_identity', lambda cut, commit: {}):
            try:
                self.nightly.main_with(['--plan', str(self.dir / 'p.json'), '--evidence-root', str(self.dir / 'e'),
                                        '--harness-commit', 'a' * 40, '--tools-repo', str(self.dir), '--ct-repo', str(self.dir)])
            except Exception:
                pass
        self.assertTrue(execs)
        argv = execs[0]
        self.assertIn('--tools-repo', argv)
        self.assertEqual(argv[argv.index('--tools-repo') + 1], str(self.dir.resolve()))


# ------------------------------------------------------------------ X-A5

class XA5ResyncTest(unittest.TestCase):
    def test_resync_0_after_the_bound_line_is_required(self):
        obs = {'wait_rows': [{'fwd0': [True, 503], 'fwd1': [True, 503]}] * 3, 'wait_s': 30,
               'epoch_waits': {'fwd0': 6, 'fwd1': 6}, 'bound_lines': {'fwd0': 1, 'fwd1': 1}, 'restarts': {'fwd0': 0, 'fwd1': 0},
               'ready_after_genesis': True, 'resync_after_bound': {'fwd0': 1, 'fwd1': 0}}
        self.assertIn('fwd1 logged no RESYNC(0) after "ME epoch bound"', activation.judge_a5(obs)['reasons'])
        self.assertEqual(activation.resync_after_bound('ME epoch bound: 7\nregistered (term 1, sourceEpoch 7): T1 head probe, then '
                                                 'RESYNC(0)\n'), 1)
        self.assertEqual(activation.resync_after_bound('registered: then RESYNC(0)\nME epoch bound: 7\n'), 0)


# ------------------------------------------------------------------ findings of 2026-11-04 (rc2-cut-3)

class PartialActivationTest(RecordBase):
    def test_an_audit_of_a_partial_step_accepts_slots_not_started_yet_and_still_refuses_foreign(self):
        m = T.audit_manifest(self.temp.name)
        listing = T.listing_for(m)
        listing['processes'] = [p for p in listing['processes'] if not p['role'].startswith('fwd')]
        self.assertEqual(release_cut.audit_check(listing, m, aeron_version='1.53.1')['status'], 'REFUSED')
        report = release_cut.audit_check(listing, m, aeron_version='1.53.1', not_started=('fwd0', 'fwd1'))
        self.assertEqual(report['status'], 'OK', report['findings'])
        self.assertEqual(sorted(report['not_started']), ['fwd0', 'fwd1'])
        listing['processes'].append({'role': 'assets-bridge', 'running': True, 'files': {}})
        self.assertEqual(release_cut.audit_check(listing, m, aeron_version='1.53.1', not_started=('fwd0', 'fwd1'))['status'],
                         'REFUSED')

    def test_the_not_started_set_is_derived_from_the_steps_run(self):
        self.assertEqual(activation.not_started_by_steps(['snapshot_genesis', 'start_tap_witness', 'me_genesis', 'arm_money_journal',
                                                    'start_projector', 'start_bridges']), ('fwd0', 'fwd1'))
        self.assertEqual(activation.not_started_by_steps(['snapshot_genesis', 'start_tap_witness', 'me_genesis', 'arm_money_journal',
                                                    'start_projector']), ('bridge0', 'bridge1', 'fwd0', 'fwd1'))

    def test_a_partial_activation_reads_incomplete_not_refused(self):
        self.d.tap = self.d.tap[:1]
        Path(self.d.commands[0]['output']).write_text('CoreConfig 1 result 3\n')
        self.d.requests = [r for r in self.d.requests if not r['reply'].get('meEpoch')]
        self.d.audit = {'status': 'OK', 'findings': [], 'members_up': {'me': 3, 'ae': 3}, 'stopped': [],
                        'not_started': ['fwd0', 'fwd1']}
        del self.d.owner['boot']['phases']['core_bound_ns']
        self.d.write()
        rec = self.record()
        self.assertIn(rec['status'], ('INCOMPLETE', 'ABORTED'), rec['refusals'])


class RecordCliTest(RecordBase):
    def test_a_run_dir_whose_result_has_no_state_root_reads_it_from_the_manifest(self):
        (self.d.run / 'result.json').write_text(json.dumps({'status': 'PASS'}))
        (self.d.run / 'manifest.json').write_text(json.dumps(dict(self.d.manifest, state_root=str(self.d.state))))
        rec = self.record()
        self.assertEqual(rec['status'], 'OK', rec['refusals'])



class LateJoinerCatchUpTest(unittest.TestCase):
    """X-A4 live: the followers' views are stale (-1 / 96) and the leader's advances under timers, so the late
    member's catch-up is judged in the leader's view against an earlier leader position."""
    LEADER = ('memberId=0 leaderMemberId=0 activeMembers=[ClusterMember{id=0, isBallotSent=false, isLeader=true, leadershipTermId=1, '
              'logPosition=%d, x=1}, ClusterMember{id=1, isBallotSent=false, isLeader=false, leadershipTermId=1, logPosition=%d, '
              'x=1}, ClusterMember{id=2, isBallotSent=false, isLeader=false, leadershipTermId=1, logPosition=%d, x=1}]')
    FOLLOWER = ('memberId=2 leaderMemberId=0 activeMembers=[ClusterMember{id=0, isBallotSent=false, isLeader=true, '
                'leadershipTermId=1, logPosition=-1, x=1}, ClusterMember{id=2, isBallotSent=false, isLeader=false, '
                'leadershipTermId=0, logPosition=96, x=1}]')

    def test_only_the_leaders_own_view_counts(self):
        self.assertIsNone(activation.leader_view(self.FOLLOWER))
        self.assertEqual(activation.leader_view(self.LEADER % (442208, 442208, 264096)), (0, {0: 442208, 1: 442208, 2: 264096}))

    def test_catch_up_against_an_earlier_leader_position(self):
        s1 = {'leader': 0, 'positions': {0: 442208, 1: 442208, 2: 264096}}
        s2 = {'leader': 0, 'positions': {0: 470000, 1: 470000, 2: 289632}}
        s3 = {'leader': 0, 'positions': {0: 495000, 1: 495000, 2: 471000}}
        self.assertFalse(activation.caught_up([s1, s2], 2)['caught_up'])
        self.assertTrue(activation.caught_up([s1, s2, s3], 2)['caught_up'])
        r5 = {'journal_seq': 1, 'me_epoch': 7}
        obs = {'record5': {'me0': r5, 'me1': dict(r5), 'me2': dict(r5)}, 'late_ready': {'me2': True, 'ae2': True},
               'ae_catch_up': {'caught_up': False}}
        self.assertIn('did not catch up', ' '.join(activation.judge_a4(obs)['reasons']))



# ------------------------------------------------------------------ rc2-cut-4: the final record after a recovery

class Cut4LateJoinerCoreIdTest(RecordBase):
    def test_a_member_that_has_not_applied_coreconfig_yet_does_not_make_the_id_unobservable(self):
        T.write_ae_member(self.d.state, 'ae2', [b'\0' * 40])           # the late joiner: no CoreConfig in its log yet
        rec = self.record()
        self.assertEqual(rec['core']['genesisId'], self.gid, rec['refusals'])
        self.assertEqual(rec['core']['read_from'], ['ae0', 'ae1'])
        self.assertEqual(rec['core']['not_applied'], ['ae2'])
        self.assertEqual(rec['status'], 'OK', rec['refusals'])

    def test_two_different_applied_ids_still_refuse_and_one_member_alone_is_not_enough(self):
        T.write_ae_member(self.d.state, 'ae1', [T.core_config_payload(1, self.gid + 2)])
        self.assertEqual(self.record()['status'], 'REFUSED')
        T.write_ae_member(self.d.state, 'ae1', [b'\0' * 40])
        T.write_ae_member(self.d.state, 'ae2', [b'\0' * 40])
        rec = self.record()
        self.assertEqual(rec['core']['genesisId'], 'not observable')     # a majority must hold the applied id


class Cut4RecordKindTest(RecordBase):
    def test_intermediate_records_stay_out_of_the_set(self):
        final = self.record()
        self.assertEqual(final['record_kind'], 'final')
        pre = release_cut.activation_record(self.d.run, journal_schema=T.ME_JOURNAL, record_kind='intermediate')
        self.assertEqual(pre['record_kind'], 'intermediate')
        self.assertEqual(release_cut.check_record_set([pre, final]), [])     # same run id by design, never a repeat
        release_cut.write_activation_record(self.d.run, self.d.run / 'rc2-activation-record.before-recovery.json',
                                        journal_schema=T.ME_JOURNAL, record_kind='intermediate')
        release_cut.write_activation_record(self.d.run, journal_schema=T.ME_JOURNAL)
        release_cut.write_activation_record(self.d.run, self.d.run / 'rc2-activation-record.forward.json', journal_schema=T.ME_JOURNAL)
        import contextlib, io
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = release_cut.main(['activation-records', str(self.d.run)])
        listed = json.loads(out.getvalue())
        self.assertEqual(sorted(Path(p).name for p in listed['records']),
                         ['rc2-activation-record.forward.json', 'rc2-activation-record.json'])
        self.assertEqual(listed['skipped_intermediate'], [str(self.d.run / 'rc2-activation-record.before-recovery.json')])
        self.assertIn('repeats', ' '.join(listed['refusals']))           # two FINAL records of one run do repeat: refused


class Cut4CompleteAfterRecoveryTest(unittest.TestCase):
    def test_the_steps_after_a_recovery_complete_the_activation(self):
        self.assertEqual(activation.COMPLETE_STEPS, ['configure_risk', 'fund', 'verify_funded', 'start_forwarders'])
        f = types.SimpleNamespace(registry={'boot': {'phases': {}}}, save=lambda: None)
        calls = []
        moneys = iter([{'meEpoch': 0}, {'meEpoch': 7}])
        with mock.patch.object(activation, '_money', lambda fx: next(moneys)), \
                mock.patch.object(activation, '_steps', lambda fx, plan, steps: calls.append(list(steps))), \
                mock.patch.object(activation.time, 'sleep', lambda s: None):
            out = activation.complete_activation(f, {}, bound_s=10)
        self.assertTrue(out['bound'])
        self.assertIn('core_bound_ns', f.registry['boot']['phases'])
        self.assertEqual(calls, [activation.COMPLETE_STEPS])
        moneys = iter([{'meEpoch': 0}] * 50)
        with mock.patch.object(activation, '_money', lambda fx: next(moneys)), \
                mock.patch.object(activation, '_steps', lambda fx, plan, steps: calls.append(steps)), \
                mock.patch.object(activation.time, 'sleep', lambda s: None), mock.patch.object(activation.time, 'time', iter(range(0, 1000, 5)).__next__):
            self.assertFalse(activation.complete_activation(f, {}, bound_s=10)['bound'])


    def test_the_judges_require_the_final_record_ok_after_a_successful_recovery(self):
        done = {'steps': list(activation.COMPLETE_STEPS)}
        a3 = {'driver': {'exit': 1, 'out': 'ADMIN OPEN GLOBAL never accepted: last reason 41 ME_LANE_INACTIVE'},
              'gate_no_bridge': 'GENESIS', 'probe_open_no_bridge': {'meaning': 'REFUSED', 'reason': 41},
              'before': {'status': 'INCOMPLETE'}, 'bound_after_s': 12.9, 'gate_after_bind': 'GENESIS',
              'probe_open_after_bind': {'meaning': 'ANSWERED', 'result': 'ACCEPTED'}, 'gate_final': 'OPEN', 'completion': done}
        self.assertEqual(activation.judge_a3(dict(a3, record_after={'status': 'OK'}))['verdict'], 'PASS')
        v = activation.judge_a3(dict(a3, record_after={'status': 'INCOMPLETE', 'refusals': ['phase order']}))
        self.assertIn('the final record after the recovery reads INCOMPLETE', ' '.join(v['reasons']))
        r5 = {'journal_seq': 1}
        obs = {'record5': {'me0': r5, 'me1': dict(r5), 'me2': dict(r5)}, 'late_ready': {}, 'ae_catch_up': {'caught_up': True},
               'record': {'status': 'INCOMPLETE', 'refusals': ['core genesisId not observable']}}
        self.assertIn('the activation record reads INCOMPLETE', ' '.join(activation.judge_a4(obs)['reasons']))


if __name__ == '__main__':
    unittest.main()
