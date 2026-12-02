# SPDX-License-Identifier: Apache-2.0
"""The activation scenarios at the current wire (activation.py). No Docker: the case table, the settings, the X-A judges,
the record-5 reader and the runner dispatch."""
import json
from pathlib import Path
import tempfile
import types
import unittest
from unittest import mock

from contracts import Inconclusive, Violation
import activation
import test_release_cut as T


class CaseTableTest(unittest.TestCase):
    def test_four_activation_cases_on_the_act_kinds(self):
        self.assertEqual(activation.SCENARIO_NAMES, ['core-act-fwdfirst', 'core-act-latemember', 'core-act-leaderkill',
                                                     'core-act-nobridge'])
        self.assertEqual(activation.case_for('core-act-nobridge', 's17-act'), 'X-A3')
        self.assertEqual(activation.case_for('core-act-fwdfirst', 's17-act-embedded'), 'X-A5')
        with self.assertRaisesRegex(Inconclusive, 'runs on the s17-act or s17-act-embedded kinds, not s17'):
            activation.case_for('core-act-leaderkill', 's17')

    def test_the_retired_cases_are_unknown(self):
        """X-A2 (a genesis stopped between CoreConfig records) does not exist on a one-record genesis; the cross-version
        and rollback cases are retired with the clean genesis."""
        for name in ('core-act-toolkill', 'core-act-toolkill-2', 'core-xver-me-new-on-old-log', 'core-rollback-old-line'):
            with self.subTest(name=name), self.assertRaisesRegex(Inconclusive, 'unknown activation scenario'):
                activation.case_for(name, 's17-act')


class SettingsTest(unittest.TestCase):
    def test_every_timing_size_is_a_setting_and_strict(self):
        s = activation.settings({})
        self.assertEqual(s, activation.DEFAULTS)
        self.assertEqual(activation.settings({'ACT_LATE_JOIN_S': '45'})['ACT_LATE_JOIN_S'], 45)
        for bad in ('soon', '0', '-3'):
            with self.subTest(bad=bad), self.assertRaisesRegex(Violation, 'ACT_FWD_WAIT_S must be a positive number'):
                activation.settings({'ACT_FWD_WAIT_S': bad})

    def test_the_harness_never_shortens_the_quorum_wait(self):
        activation.check_engine_env({'CLUSTER_NODE': '0'})
        with self.assertRaisesRegex(Violation, 'never sets ENGINE_QUORUM_WAIT_MS'):
            activation.check_engine_env({'ENGINE_QUORUM_WAIT_MS': '5000'})


class ActJudgeTest(unittest.TestCase):
    def test_xa1_the_same_id_rerun_meets_the_recorded_genesis_record(self):
        obs = {'record': {'status': 'OK', 'members_up': {'me': 2, 'ae': 3}}, 'killed': 'me0',
               'audit': {'stopped': [{'role': 'me0', 'registered_fault_target': True}]},
               'rerun_core': {'exit': 1, 'out': 'CoreConfig 1 result 1\n'}, 'rerun_me': {'exit': 0, 'out': 'EPOCH 15112027\n'},
               'me_engine_configs_after_rerun': {'me1': 1, 'me2': 1}, 'restart_ready': True, 'gate': 'OPEN', 'genesis_id': 15112027}
        self.assertEqual(activation.judge_a1(obs)['verdict'], 'PASS', activation.judge_a1(obs)['reasons'])
        bad = dict(obs, record={'status': 'OK', 'members_up': {'me': 3, 'ae': 3}})
        self.assertIn('members_up me 3, want 2/3 at the record time', activation.judge_a1(bad)['reasons'])
        text = 'the core tool re-run did not meet the recorded genesis record (DUPLICATE at CoreConfig 1)'
        for rerun in ({'exit': 0, 'out': 'CoreConfig 1 result 3\n'},      # a second ADOPT: the record was lost
                      {'exit': 1, 'out': 'CoreConfig 1 result 4\n'},      # STALE: the core recorded a later CoreConfig
                      {'exit': 1, 'out': ''}):
            with self.subTest(rerun=rerun):
                self.assertIn(text, activation.judge_a1(dict(obs, rerun_core=rerun))['reasons'])
        bad = dict(obs, me_engine_configs_after_rerun={'me1': 2, 'me2': 1})
        self.assertIn('the ME FRESH re-run wrote a second engine_config record on me1', activation.judge_a1(bad)['reasons'])

    def test_xa3(self):
        obs = {'driver': {'exit': 1, 'out': 'ADMIN OPEN GLOBAL never accepted: last reason 41 ME_LANE_INACTIVE'},
               'gate_no_bridge': 'GENESIS', 'probe_open_no_bridge': {'meaning': 'REFUSED', 'reason': 41},
               'before': {'status': 'INCOMPLETE'}, 'bound_after_s': 12.9, 'gate_after_bind': 'GENESIS',
               'probe_open_after_bind': {'meaning': 'ANSWERED', 'result': 'ACCEPTED'}, 'gate_final': 'OPEN'}
        self.assertEqual(activation.judge_a3(obs)['verdict'], 'PASS', activation.judge_a3(obs)['reasons'])
        self.assertIn('the gate left GENESIS before the explicit open (OPEN)',
                      activation.judge_a3(dict(obs, gate_after_bind='OPEN'))['reasons'])
        self.assertIn('the no-bridge genesis driver did not fail on 41 ME_LANE_INACTIVE',
                      activation.judge_a3(dict(obs, driver={'exit': 1, 'out': 'last reason 40 FEED_HALTED'}))['reasons'])

    def test_xa4_record_5_equal_except_member_local_fields(self):
        r5 = {'journal_seq': 1, 'me_epoch': 7, 'behavior_version': 2, 'max_wire_version': 13, 'source': 'me0', 'recording': 0,
              'position': 96}
        obs = {'record5': {'me0': r5, 'me1': dict(r5, source='me1'), 'me2': dict(r5, source='me2', recording=3)},
               'ae_catch_up': {'caught_up': True}, 'late_ready': {'me2': True, 'ae2': True}}
        self.assertEqual(activation.judge_a4(obs)['verdict'], 'PASS', activation.judge_a4(obs)['reasons'])
        obs['record5']['me2']['me_epoch'] = 9
        self.assertIn('me2 record 5 differs from me0 in me_epoch', activation.judge_a4(obs)['reasons'])

    def test_xa5(self):
        obs = {'wait_rows': [{'fwd0': [True, 503], 'fwd1': [True, 503]}] * 30, 'wait_s': 30, 'epoch_waits': {'fwd0': 6, 'fwd1': 6},
               'bound_lines': {'fwd0': 1, 'fwd1': 1}, 'restarts': {'fwd0': 0, 'fwd1': 0}, 'ready_after_genesis': True,
               'resync_after_bound': {'fwd0': 1, 'fwd1': 1}}
        self.assertEqual(activation.judge_a5(obs)['verdict'], 'PASS', activation.judge_a5(obs)['reasons'])
        bad = dict(obs, wait_rows=obs['wait_rows'][:-1] + [{'fwd0': [True, 200], 'fwd1': [True, 503]}])
        self.assertIn('fwd0 answered /ready 200 while the epoch was 0', activation.judge_a5(bad)['reasons'])
        bad = dict(obs, wait_rows=[{'fwd0': [False, None], 'fwd1': [True, 503]}])
        self.assertIn('fwd0 exited before the genesis', ' '.join(activation.judge_a5(bad)['reasons']))
        self.assertIn('fwd1 restarted 1 time(s)', activation.judge_a5(dict(obs, restarts={'fwd0': 0, 'fwd1': 1}))['reasons'])


class JournalRecordsTest(unittest.TestCase):
    def test_record_5_is_read_through_the_pinned_schema_version(self):
        f = types.SimpleNamespace(journal_dump=lambda m: T.record5(T.GID, source=m).splitlines())
        out, counts = activation._journal_records(f, ['me0', 'me1'])
        self.assertEqual((out['me0']['max_wire_version'], out['me0']['behavior_version'], counts), (13, 2, {'me0': 1, 'me1': 1}))
        old = types.SimpleNamespace(journal_dump=lambda m: T.record5(T.GID, source=m, schema_version=1).splitlines())
        with self.assertRaisesRegex(Inconclusive, 'ME record 5 on me0: schema 4 version 1 is not the pinned version 2'):
            activation._journal_records(old, ['me0'])


class RunnerDispatchTest(unittest.TestCase):
    def test_runner_routes_only_the_activation_prefix(self):
        source = (Path(__file__).resolve().parent / 'runner.py').read_text()
        self.assertIn("args.scenario.startswith(activation.PREFIX)", source)
        self.assertNotIn('core-xver-', source)
        self.assertNotIn('core-rollback-', source)

    def test_scenario_refuses_an_unknown_name_before_touching_the_box(self):
        with tempfile.TemporaryDirectory() as d:
            m = Path(d) / 'manifest.json'
            m.write_text(json.dumps({'manifest_kind': 's17-act'}))
            with self.assertRaisesRegex(Inconclusive, 'unknown activation scenario'):
                activation.scenario(m, 'core-act-toolkill', Path(d) / 'out')


if __name__ == '__main__':
    unittest.main()
