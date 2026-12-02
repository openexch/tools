# SPDX-License-Identifier: Apache-2.0
"""The activation scenarios at the current wire: one genesis run on the cut's own builds, faulted at one point.

Scenarios (runner.py dispatches every ``core-act-*`` name here), on the ``s17-act`` (engines external) and
``s17-act-embedded`` kinds:
  core-act-leaderkill   X-A1  the ME leader killed after the ME genesis; the rest of the genesis runs on two members
  core-act-nobridge     X-A3  the core genesis with no bridge (41 ME_LANE_INACTIVE), then the bridges and an explicit OPEN
  core-act-latemember   X-A4  me2 and ae2 join after the genesis and catch up
  core-act-fwdfirst     X-A5  the forwarders start before the ME genesis and wait for the epoch

The core's genesis is one CoreConfig (configVersion 1 ADOPTed at behaviour 4), so a genesis stopped between CoreConfig
records (the former X-A2) does not exist. The cross-version cases (new jars on v0.5.0-beta states, the bridge on an old
archive) and the rollback to the old line are retired with the clean genesis; they come back as a designed upgrade suite
after v1.0.0. Every verdict is judged on observed exits, /ready answers, the probes' answers and log lines.

Environment (host paths, no machine default; a run that needs one stops with a message naming it):
  ACT_CUT   the cut manifest the run's manifest was derived from
  plus the ``ACT_*`` timing settings below (positive numbers, each with its measured default).
"""
import copy
import json
import os
from pathlib import Path
import re
import time

from contracts import Inconclusive, Violation
import release_cut
from machine_paths import env_path

PREFIX = 'core-act-'
KINDS = ('s17-act', 's17-act-embedded')
DEFAULTS = {'ACT_LATE_JOIN_S': 30, 'ACT_FWD_WAIT_S': 30, 'ACT_AE_QUIESCE_S': 120, 'ACT_BIND_WAIT_S': 60,
            'ACT_ENGINE_READY_S': 120, 'ACT_DRIVER_S': 150, 'ACT_ME_DRIVER_S': 120, 'ACT_EPOCH_WAITS_MIN': 2,
            'ACT_RESTART_READY_S': 120, 'ACT_FWD_READY_S': 90}
_S = dict(DEFAULTS)                        # the run's settings (scenario() fills it), read by the helpers below
CUT = env_path('ACT_CUT', 'the cut manifest the run was derived from')
CASES = {'core-act-leaderkill': ('X-A1', '33'), 'core-act-nobridge': ('X-A3', '36'), 'core-act-latemember': ('X-A4', '37'),
         'core-act-fwdfirst': ('X-A5', '39')}
SCENARIO_NAMES = sorted(CASES)
ADMIN_RESULTS = {0: 'ACCEPTED', 1: 'DUPLICATE', 2: 'REJECTED', 3: 'ADOPTED', 4: 'STALE'}
# ItCoreDriver's line when the global gate never opened (cluster-tools app/forwarder/it/ItCoreDriver.java)
NO_BRIDGE = re.compile(r'ADMIN OPEN GLOBAL never accepted: last reason 41 ME_LANE_INACTIVE')
VERDICT_STATUS = {'PASS': 'PASS', 'FAIL': 'FAIL', 'INCONCLUSIVE': 'INCONCLUSIVE'}


def settings(env=None):
    """The activation settings: every value a setting with its default; a value that is not a positive number is refused."""
    env = os.environ if env is None else env
    out = {}
    for key, default in DEFAULTS.items():
        raw = env.get(key)
        if raw is None:
            out[key] = default
            continue
        try:
            value = float(raw)
        except ValueError:
            value = -1
        if value <= 0:
            raise Violation(f'{key} must be a positive number, got {raw!r}')
        out[key] = int(value) if value == int(value) else value
    return out


def check_engine_env(env):
    """The production quorum wait is used unchanged; the harness never shortens it."""
    if 'ENGINE_QUORUM_WAIT_MS' in env:
        raise Violation('the activation runs use the engine default; the harness never sets ENGINE_QUORUM_WAIT_MS')


def case_for(scenario, kind):
    if scenario not in CASES:
        raise Inconclusive('unknown activation scenario: ' + scenario)
    if kind not in KINDS:
        raise Inconclusive(f'{scenario} runs on the {" or ".join(KINDS)} kinds, not {kind}')
    return CASES[scenario][0]


# ------------------------------------------------------------------ the judges

def _results(out):
    """``CoreConfig <v> result <code>`` lines of an ItCoreDriver output: {version: result name}."""
    return {int(v): ADMIN_RESULTS.get(int(r), r) for v, r in re.findall(r'CoreConfig (\d+) result (\d+)', out or '')}


def judge_a1(obs):
    """X-A1. The genesis re-run with the same id meets the recorded genesis CoreConfig: equal record, DUPLICATE, and the
    driver (which accepts only ADOPTED) exits non-zero; the ME FRESH re-run answers the bound epoch."""
    reasons = []
    rec = obs['record']
    if rec.get('status') != 'OK':
        reasons.append(f'the activation record reads {rec.get("status")}, want OK: {rec.get("refusals")}')
    if (rec.get('members_up') or {}).get('me') != 2:
        reasons.append(f'members_up me {(rec.get("members_up") or {}).get("me")}, want 2/3 at the record time')
    if obs['killed'] not in [s['role'] for s in obs['audit'].get('stopped') or []]:
        reasons.append(f'the audit does not name the killed member {obs["killed"]}')
    if obs['rerun_core'].get('exit') == 0 or _results(obs['rerun_core'].get('out')).get(1) != 'DUPLICATE':
        reasons.append('the core tool re-run did not meet the recorded genesis record (DUPLICATE at CoreConfig 1)')
    if obs['rerun_me'].get('exit') != 0 or f'EPOCH {obs["genesis_id"]}' not in obs['rerun_me'].get('out', ''):
        reasons.append('the ME FRESH re-run with the same id did not answer the bound epoch (DUPLICATE)')
    for m, n in sorted(obs['me_engine_configs_after_rerun'].items()):
        if n != 1:
            reasons.append(f'the ME FRESH re-run wrote a second engine_config record on {m}')
    if not obs.get('restart_ready'):
        reasons.append('the killed member did not come back ready')
    if obs.get('gate') != 'OPEN':
        reasons.append(f'the gate is {obs.get("gate")} after the genesis')
    return {'verdict': 'FAIL' if reasons else 'PASS', 'reasons': reasons}


def _final_ok(obs, reasons):
    """After a successful recovery the final activation record (activation step 7's deliverable) reads OK."""
    if 'record_after' in obs and (obs.get('completion') or {}).get('steps'):
        status = (obs['record_after'] or {}).get('status')
        if status != 'OK':
            reasons.append(f'the final record after the recovery reads {status}: {(obs["record_after"] or {}).get("refusals")}')


def judge_a3(obs):
    reasons = []
    if obs['driver'].get('exit') == 0 or not NO_BRIDGE.search(obs['driver'].get('out', '')):
        reasons.append('the no-bridge genesis driver did not fail on 41 ME_LANE_INACTIVE')
    if obs['gate_no_bridge'] != 'GENESIS':
        reasons.append(f'the gate is {obs["gate_no_bridge"]} with no bridge, want GENESIS')
    p = obs['probe_open_no_bridge']
    if p.get('meaning') != 'REFUSED' or p.get('reason') != 41:
        reasons.append(f'the explicit OPEN with no bridge was not REJECTED 41: {p}')
    if obs['before'].get('status') not in ('INCOMPLETE', 'ABORTED'):
        reasons.append(f'the record before the open reads {obs["before"].get("status")}, want INCOMPLETE')
    if obs.get('bound_after_s') is None:
        reasons.append('the epoch did not bind after the bridge started')
    if obs['gate_after_bind'] != 'GENESIS':
        reasons.append(f'the gate left GENESIS before the explicit open ({obs["gate_after_bind"]})')
    p = obs['probe_open_after_bind']
    if p.get('result') != 'ACCEPTED' or obs.get('gate_final') != 'OPEN':
        reasons.append(f'the explicit OPEN after the bind was not ACCEPTED to [OPEN, ADMIN]: {p} gate {obs.get("gate_final")}')
    _final_ok(obs, reasons)
    return {'verdict': 'FAIL' if reasons else 'PASS', 'reasons': reasons}


LOCAL_FIELDS = {'source', 'recording'}


def judge_a4(obs):
    reasons = []
    r5 = obs['record5']
    if set(r5) != {'me0', 'me1', 'me2'}:
        reasons.append(f'record 5 not dumped on every member: {sorted(r5)}')
    else:
        ref = r5['me0']
        for m in ('me1', 'me2'):
            for k in sorted(set(ref) | set(r5[m])):
                if k not in LOCAL_FIELDS and ref.get(k) != r5[m].get(k):
                    reasons.append(f'{m} record 5 differs from me0 in {k}')
    if not obs['ae_catch_up'].get('caught_up'):
        reasons.append(f'the AE late joiner did not catch up in the leader\'s view within the bound: {obs["ae_catch_up"]}')
    if 'record' in obs and (obs['record'] or {}).get('status') != 'OK':
        reasons.append(f'the activation record reads {(obs["record"] or {}).get("status")}: {(obs["record"] or {}).get("refusals")}')
    for m, ready in sorted(obs['late_ready'].items()):
        if not ready:
            reasons.append(f'the late member {m} did not become ready')
    return {'verdict': 'FAIL' if reasons else 'PASS', 'reasons': reasons}


def resync_after_bound(text):
    """RESYNC(0) lines after the forwarder's "ME epoch bound" line."""
    lines = (text or '').splitlines()
    bound = next((i for i, l in enumerate(lines) if 'ME epoch bound' in l), None)
    return 0 if bound is None else sum(1 for l in lines[bound + 1:] if 'RESYNC(0)' in l)


def judge_a5(obs):
    reasons = []
    for row in obs['wait_rows']:
        for fwd, (running, status) in sorted(row.items()):
            if not running:
                reasons.append(f'{fwd} exited before the genesis (wait row)')
            elif status == 200:
                reasons.append(f'{fwd} answered /ready 200 while the epoch was 0')
    reasons = sorted(set(reasons))
    for fwd in ('fwd0', 'fwd1'):
        if not (obs.get('resync_after_bound') or {}).get(fwd):
            reasons.append(f'{fwd} logged no RESYNC(0) after "ME epoch bound"')
        if obs['epoch_waits'].get(fwd, 0) < obs.get('epoch_waits_min', 2):
            reasons.append(f'{fwd} logged {obs["epoch_waits"].get(fwd, 0)} epoch wait(s); a reconnect every about 5 s expected')
        if not obs['bound_lines'].get(fwd):
            reasons.append(f'{fwd} never logged "ME epoch bound"')
        if obs['restarts'].get(fwd):
            reasons.append(f'{fwd} restarted {obs["restarts"][fwd]} time(s)')
    if not obs.get('ready_after_genesis'):
        reasons.append('the forwarders did not become ready after the genesis')
    return {'verdict': 'FAIL' if reasons else 'PASS', 'reasons': reasons}


MEMBER_ROW = re.compile(r'ClusterMember\{id=(\d+), [^{}]*?isLeader=(true|false), [^{}]*?logPosition=(-?\d+)')


def leader_view(text):
    """(leader id, {member id: logPosition}) from one ``list-members`` output when it is the leader's own (its memberId row
    says isLeader=true), else None: a follower's view of its peers is stale."""
    own = re.search(r'memberId=(\d+)', text)
    rows = {int(i): (lead == 'true', int(p)) for i, lead, p in MEMBER_ROW.findall(text)}
    if not own or int(own.group(1)) not in rows or not rows[int(own.group(1))][0]:
        return None
    return int(own.group(1)), {i: p for i, (_, p) in rows.items()}


def caught_up(samples, late):
    """The AE log advances under the engines' own timers, so exact equality is never seen; the late member has caught up
    when, in the leader's view, its logPosition reaches the leader's position of an EARLIER sample."""
    for earlier, later in zip(samples, samples[1:]):
        if later['positions'].get(late, -1) >= earlier['positions'][earlier['leader']]:
            return {'caught_up': True, 'leader_position_before': earlier['positions'][earlier['leader']],
                    'late_position_after': later['positions'][late]}
    return {'caught_up': False}


def not_started_by_steps(done):
    """The slots a genesis stopped after ``done`` has not started yet (the audit names them, never a finding)."""
    out = []
    if 'start_bridges' not in done:
        out += ['bridge0', 'bridge1']
    if 'start_forwarders' not in done:
        out += ['fwd0', 'fwd1']
    return tuple(out)


# ------------------------------------------------------------------ scenario plumbing

def _note(out, **kw):
    kw['at_ns'] = time.time_ns()
    with (Path(out) / 'timeline.jsonl').open('a') as stream:
        stream.write(json.dumps(kw, default=str) + '\n')


def _docker_logs(f, role):
    from credentials import redact
    cid = f.registry['containers'][role]
    r = f.command(['docker', 'logs', '--timestamps', cid], check=False)
    return redact((r.stdout or '') + (r.stderr or ''), f.secret_values)


def _cut_aeron():
    try:
        return json.loads(CUT.read_text())['substrate']['aeron']['host_aeronmd']
    except (OSError, ValueError, KeyError):
        return None


def _audit(f, out, name, started_only=False, not_started=()):
    try:
        return release_cut.audit_fixture(f, Path(out) / name, aeron_version=_cut_aeron(), started_only=started_only,
                                         not_started=not_started)
    except Exception as error:
        report = {'status': 'ERROR', 'error': str(error)[:500], 'findings': [str(error)[:300]], 'stopped': [], 'members_up': {}}
        (Path(out) / name).write_text(json.dumps(report, indent=1) + '\n')
        return report


def _record(f, out, audit, name='rc2-activation-record.json'):
    kind = 'intermediate' if 'before-recovery' in name else 'final'
    record, _ = release_cut.write_activation_record(out, Path(out) / name, state_root=f.root, audit=audit, record_kind=kind)
    return record


def _money(f):
    meaning, reply = f.core('money-dump', 'probe-admin', timeout=60)
    return reply or {'meaning': meaning}


COMPLETE_STEPS = ['configure_risk', 'fund', 'verify_funded', 'start_forwarders']


def complete_activation(f, plan, bound_s=None):
    """After a successful recovery the activation is completed as a clean genesis completes it: the bind is observed
    (money-dump meEpoch, the core_bound_ns phase), then risk, a first deposit, the funded check and the forwarders, so the
    final record has every field. Not bound within the bound: nothing more is run (the record stays INCOMPLETE)."""
    bound_s = _S['ACT_BIND_WAIT_S'] if bound_s is None else bound_s
    t = time.time()
    while time.time() - t < bound_s:
        if _money(f).get('meEpoch'):
            f.registry['boot']['phases']['core_bound_ns'] = time.time_ns(); f.save()
            _steps(f, plan, COMPLETE_STEPS)
            return {'bound': True, 'steps': list(COMPLETE_STEPS)}
        time.sleep(2)
    return {'bound': False, 'steps': []}


def _child_exits(fixtures):
    codes = []
    for f in fixtures:
        commands = Path(f.root) / 'commands.jsonl'
        if not commands.exists():
            continue
        for line in commands.read_text().splitlines():
            r = json.loads(line)
            if 'accepted_exit_codes' in r:
                codes.append(0 if r['exit_code'] in r['accepted_exit_codes'] else r['exit_code'])
    return codes or [0]


def _spawn_engine(f, role):
    engine, i = role[:2], int(role[2:])
    env = f.engine_env(engine, i)
    check_engine_env(env)
    return f.spawn(role, f.engine_command(engine, i), env)


def _state(f, role):
    return f.inspect('container', f.registry['containers'][role])['State']


def _result(verdict, extra, fixtures, assertions):
    status = VERDICT_STATUS[verdict['verdict']]
    if fixtures and 'state_root' not in extra:          # The activation-record CLI reads the run's state root
        extra = dict(extra, state_root=str(fixtures[0].root))
    return dict(extra, status=status, act_verdict=verdict['verdict'], verdict=verdict, assertions=assertions, processed=1,
                skipped=0, child_exit_codes=_child_exits(fixtures))


def _boot_engines(f, stop_before=()):
    """CoreFixture.start up to the engines' /ready with one seam: members ``stop_before`` are stopped (registered fault
    targets) before the genesis (X-A4)."""
    from core_fixture import ENGINES, REGENESIS_HEAL_BOUND_S
    f.check_image(); f.stage_artifacts(); f.start_network()
    f.spawn('probe', f.probe_command())
    f.start_database()
    f.registry['boot'] = {'started_ns': time.time_ns(), 'phases': {}}
    for engine in ('ae', 'me'):
        for i in range(3):
            _spawn_engine(f, f'{engine}{i}')
    for role in stop_before:
        f.stop(role, heal_bound_s=REGENESIS_HEAL_BOUND_S)
    for engine in ('ae', 'me'):
        for i in range(3):
            if f'{engine}{i}' not in stop_before:
                f.wait_http(f'{engine}{i}', f.m['ports'][engine + '_metrics'], '/ready', timeout=_S['ACT_ENGINE_READY_S'])
    if f.engine_driver() == 'external':
        for role in ENGINES:
            if role not in stop_before:
                f.registry.setdefault('driver_identity', {})[role] = f.driver_identity(role)
    f.registry['boot']['phases']['engines_ready_ns'] = time.time_ns()
    f.save()


def _steps(f, plan, steps):
    from core_fixture import GENESIS_ORDER
    phases = f.registry['boot']['phases']
    if 'lives' not in f.registry:
        gid = f.genesis_id(1)
        f.registry['lives'] = {'1': {'me': {'genesis_id': gid}, 'core': {'genesis_id': gid}}}
        f.registry['genesis'] = {'genesis_id': gid, 'ledger_capacity': plan.get('ledger_capacity', 100_000), 'life': 1,
                                 'derivation': f.genesis_derivation()}
    names = dict(GENESIS_ORDER)
    for step in steps:
        if step == 'fund':
            phases['first_deposit_ns'] = time.time_ns()
        getattr(f, step)(plan)
        phases[names[step]] = time.time_ns()
        f.save()


def _core_driver(f, genesis_id=None, timeout=None):
    from core_fixture import PROBE_AERON_DIR
    timeout = _S['ACT_DRIVER_S'] if timeout is None else timeout
    r = f._driver('t1_core_driver', 'ItCoreDriver', 'genesis', PROBE_AERON_DIR, f._ingress('ae'),
                  genesis_id or f.genesis_id(1), 100_000, 0, 'via-bridge', timeout=timeout, check=False, accepted=(0, 1))
    return {'exit': r.returncode, 'out': (r.stdout or '') + (r.stderr or '')}


def _me_driver(f, genesis_id, timeout=None):
    from core_fixture import PROBE_AERON_DIR
    timeout = _S['ACT_ME_DRIVER_S'] if timeout is None else timeout
    r = f._driver('t1_me_driver', 'ItMeDriver', 'genesis', PROBE_AERON_DIR, f._ingress('me'), genesis_id, 100_000,
                  timeout=timeout, check=False, accepted=(0, 1, 78))
    return {'exit': r.returncode, 'out': (r.stdout or '') + (r.stderr or '')}


def _act_plan():
    import core_scenarios
    plan = copy.deepcopy(core_scenarios.SMOKE_PLAN)
    plan['tap_ms'] = 600_000
    return plan


def _gate_now(f):
    g = f.tap_gate(0)
    return g['state'] if g and g['state'] == 'OPEN' else (g['reason'] if g else None)


def _journal_records(f, members):
    """Record 5 of each member's ME journal (decoded by the pinned schema, its version checked) and the count of record-5
    frames on each member."""
    import sbe_layout
    schema = sbe_layout.load(release_cut.ME_JOURNAL_SCHEMA)
    out, counts = {}, {}
    for m in members:
        lines = f.journal_dump(m)
        r5 = release_cut._decode_record5(lines, schema)
        if r5 and 'error' in r5:
            raise Inconclusive(f'ME record 5 on {m}: {r5["error"]}')
        frames = []
        for line in lines:
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if isinstance(row, dict) and row.get('kind') == 'frame' and row.get('hex'):
                frames.append(row)
        if r5:
            r5['recording'] = frames[0].get('recording') if frames else None
            out[m] = r5
        counts[m] = sum(1 for row in frames if bytes.fromhex(row['hex'])[2:4] == b'\x05\x00')
    return out, counts


def _ae_catch_up(f, out, late=2, bound_s=None):
    from core_fixture import JAVA
    bound_s = _S['ACT_AE_QUIESCE_S'] if bound_s is None else bound_s
    samples, t = [], time.time()
    while time.time() - t < bound_s:
        for i in range(3):
            role = f'ae{i}'
            argv = JAVA + [f'-Daeron.dir=/dev/shm/aeron-{role}' if f.engine_driver() == 'external' else '-Daeron.dir=/dev/shm/aeron',
                           '-cp', '/artifacts/ae.jar', 'io.aeron.cluster.ClusterTool', '/data/state/cluster', 'list-members']
            r = f.execute(role, argv, timeout=60, check=False, accepted=tuple(range(256)))
            view = leader_view((r.stdout or '') + (r.stderr or ''))
            if view:
                samples.append({'at_ns': time.time_ns(), 'leader': view[0], 'positions': view[1]})
                _note(out, ev='leader view', leader=view[0], positions=view[1])
                break
        result = caught_up(samples, late)
        if result['caught_up']:
            return dict(result, samples=samples)
        time.sleep(3)
    return dict(caught_up(samples, late), samples=samples)


def run_act(manifest, name, out, s):
    from core_fixture import CoreFixture, GENESIS_ORDER
    f = CoreFixture(manifest, drill=True)
    plan = _act_plan()
    order = [step for step, _ in GENESIS_ORDER]
    try:
        if name == 'core-act-leaderkill':
            _boot_engines(f)
            _steps(f, plan, order[:order.index('start_bridges')])
            lead = f.leader('me')
            if lead is None:
                raise Inconclusive('no ME leader after the ME FRESH')
            f.kill(lead)
            _note(out, ev='killed ME leader', role=lead)
            _steps(f, plan, order[order.index('start_bridges'):])
            audit = _audit(f, out, 'audit.json')
            record = _record(f, out, audit)
            gid = int(f.genesis_id(1), 16)
            rerun_core = _core_driver(f)
            rerun_me = _me_driver(f, f.genesis_id(1))
            up = [m for m in ('me0', 'me1', 'me2') if m != lead]
            _, counts = _journal_records(f, up)
            try:
                f.restart(lead, ready_timeout=_S['ACT_RESTART_READY_S'])
                restarted = True
            except Inconclusive as error:
                restarted = str(error)
            obs = {'record': record, 'killed': lead, 'audit': audit, 'rerun_core': rerun_core, 'rerun_me': rerun_me,
                   'me_engine_configs_after_rerun': counts, 'restart_ready': restarted is True, 'gate': _gate_now(f),
                   'genesis_id': gid}
            verdict = judge_a1(obs)
        elif name == 'core-act-nobridge':
            _boot_engines(f)
            _steps(f, plan, order[:order.index('start_bridges')])
            driver = _core_driver(f)
            gate0 = _gate_now(f)
            meaning, reply = f.core('gate', 'probe-admin', market=0, state='OPEN', reason='ADMIN')
            ack = next((r for r in (reply or {}).get('replies') or [] if r.get('t') == 'AdminAck'), {})
            _journal_records(f, ['me0', 'me1', 'me2'])
            before = _record(f, out, _audit(f, out, 'audit.json', not_started=not_started_by_steps(order[:order.index('start_bridges')])),
                             'rc2-activation-record.before-recovery.json')
            t = time.time()
            f.start_bridges(plan)
            f.registry['boot']['phases']['bridges_ready_ns'] = time.time_ns()
            bound_after = None
            while time.time() - t < _S['ACT_BIND_WAIT_S']:
                if _money(f).get('meEpoch'):
                    bound_after = round(time.time() - t, 1)
                    f.registry['boot']['phases']['core_bound_ns'] = time.time_ns()
                    break
                time.sleep(2)
            gate1 = _gate_now(f)
            m2, r2 = f.core('gate', 'probe-admin', market=0, state='OPEN', reason='ADMIN')
            ack2 = next((r for r in (r2 or {}).get('replies') or [] if r.get('t') == 'AdminAck'), {})
            time.sleep(3)
            obs = {'driver': driver, 'gate_no_bridge': gate0, 'probe_open_no_bridge': {'meaning': meaning, 'reason': ack.get('reason')},
                   'before': before, 'bound_after_s': bound_after, 'gate_after_bind': gate1,
                   'probe_open_after_bind': {'meaning': m2, 'result': ack2.get('result')}, 'gate_final': _gate_now(f)}
            obs['completion'] = (complete_activation(f, plan) if obs['gate_final'] == 'OPEN'
                                 else {'bound': False, 'steps': [], 'why': 'not opened'})
            obs['record_after'] = _record(f, out, _audit(f, out, 'audit-end.json',
                                                         not_started=() if obs['completion']['steps'] else ('fwd0', 'fwd1')))
            verdict = judge_a3(obs)
        elif name == 'core-act-latemember':
            late = ('me2', 'ae2')
            _boot_engines(f, stop_before=late)
            rest_ready = time.time()
            _steps(f, plan, order)
            audit = _audit(f, out, 'audit.json')
            record = _record(f, out, audit)
            wait = s['ACT_LATE_JOIN_S'] - (time.time() - rest_ready)
            if wait > 0:
                time.sleep(wait)
            ready = {}
            for m in late:
                try:
                    f.restart(m, ready_timeout=_S['ACT_RESTART_READY_S'])
                    ready[m] = True
                except Inconclusive as error:
                    ready[m] = False
                    _note(out, ev='late member not ready', role=m, error=str(error))
            time.sleep(5)
            r5, _ = _journal_records(f, ['me0', 'me1', 'me2'])
            catch = _ae_catch_up(f, out)
            obs = {'record5': r5, 'ae_catch_up': catch, 'late_ready': ready, 'record': record}
            verdict = judge_a4(obs)
        elif name == 'core-act-fwdfirst':
            _boot_engines(f)
            _steps(f, plan, order[:order.index('me_genesis')])
            started = {}
            for slot in ('fwd0', 'fwd1'):
                f.spawn(slot, f.slot_command(slot), f.slot_process_env(slot))
                started[slot] = _state(f, slot)['StartedAt']
            rows = []
            t = time.time()
            while time.time() - t < s['ACT_FWD_WAIT_S']:
                row = {}
                for slot in ('fwd0', 'fwd1'):
                    st = _state(f, slot)
                    row[slot] = [st['Running'], f.http(slot, f.m['ports']['forwarder_http'], '/ready').get('status')
                                 if st['Running'] else None]
                rows.append(row)
                time.sleep(1)
            _steps(f, plan, [s_ for s_ in order[order.index('me_genesis'):] if s_ != 'start_forwarders'])
            ready = True
            for slot in ('fwd0', 'fwd1'):
                try:
                    f.wait_http(slot, f.m['ports']['forwarder_http'], '/ready', timeout=_S['ACT_FWD_READY_S'])
                    f.slots[slot] = f.slot_row(slot, f.slot_artifact(slot))
                except Inconclusive:
                    ready = False
            f.slots['shadow0'] = f.start_slot('shadow0')
            f.registry['boot']['phases']['forwarders_ready_ns'] = time.time_ns(); f.save()
            logs = {slot: _docker_logs(f, slot) for slot in ('fwd0', 'fwd1')}
            restarts = {slot: int(_state(f, slot)['StartedAt'] != started[slot]) for slot in ('fwd0', 'fwd1')}
            obs = {'wait_rows': rows, 'wait_s': s['ACT_FWD_WAIT_S'],
                   'epoch_waits': {k: v.count('waiting for the epoch') for k, v in logs.items()},
                   'bound_lines': {k: v.count('ME epoch bound') for k, v in logs.items()},
                   'resync': {k: v.count('RESYNC') for k, v in logs.items()}, 'restarts': restarts,
                   'resync_after_bound': {k: resync_after_bound(v) for k, v in logs.items()},
                   'epoch_waits_min': _S['ACT_EPOCH_WAITS_MIN'],
                   'ready_after_genesis': ready}
            obs['record'] = _record(f, out, _audit(f, out, 'audit.json'))
            verdict = judge_a5(obs)
        else:
            raise Inconclusive('unknown activation scenario: ' + name)
        (Path(out) / 'xact-observations.json').write_text(json.dumps(obs, indent=1, default=str) + '\n')
        return _result(verdict, {'case': CASES[name][0], 'row': CASES[name][1]}, [f], 6)
    finally:
        f.close()


# ------------------------------------------------------------------ entry

def scenario(manifest_path, name, out_dir):
    """runner.py entry for ``core-act-*``. The scenario owns its fixture and closes it; the result carries the case, the
    verdict and the child exit codes."""
    m = json.loads(Path(manifest_path).read_text())
    case = case_for(name, m.get('manifest_kind'))
    s = settings()
    _S.update(s)
    try:
        cut = json.loads(CUT.read_text())
    except (OSError, ValueError) as error:
        raise Inconclusive(f'the run\'s cut is unreadable ({CUT}): {error}')
    for role, name_ in (('me', 'match-cluster.jar'), ('ae', release_cut.fixture_names(cut.get('schema'))['ae'])):
        if (m.get('artifacts') or {}).get(role, {}).get('sha256') != (cut.get('artifacts') or {}).get(name_, {}).get('sha256'):
            raise Inconclusive(f'the manifest\'s {role} jar is not the cut\'s {name_} ({cut.get("cut_id")})')
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / 'settings.json').write_text(json.dumps({'settings': s, 'cut': str(CUT), 'cut_id': cut.get('cut_id'), 'case': case,
                                                   'harness_drift': m.get('harness_drift')}, indent=1))
    return run_act(manifest_path, name, out, s)
