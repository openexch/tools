# SPDX-License-Identifier: Apache-2.0
"""Artifact-only scenario runner. Unknown, incomplete and skipped evidence exits nonzero.

Hold point (dry runs only): with ``RUNNER_HOLD_AFTER_S`` set (a positive integer of seconds), a run that started a fixture
keeps it up after the scenario has decided and before the fixture is closed. The runner writes ``<output>/hold.ready``
(JSON: run id, state root, the containers, the fixture network and its PostgreSQL address) and waits until
``<output>/hold.release`` exists or the setting's seconds pass, then closes the fixture as always. The hold is recorded in
result.json under ``hold`` and never changes the decision. A nightly refuses the setting.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import shutil
import sys
import time
import traceback

import activation
from contracts import Inconclusive, Violation, check_result


HOLD_SETTING = 'RUNNER_HOLD_AFTER_S'


def hold_seconds(environ=os.environ):
    """The hold point's bound in seconds, or None when the setting is unset."""
    value = environ.get(HOLD_SETTING)
    if value is None or value == '':
        return None
    if not value.isdigit() or int(value) < 1:
        raise Violation(f'{HOLD_SETTING} must be a positive integer of seconds, got {value!r}')
    return int(value)


def hold_point(fixture, output, status, bound_s, clock=time.monotonic, sleep=time.sleep):
    """Keep the fixture up after the decision: write hold.ready, wait for hold.release or the bound; the record."""
    ready, release = Path(output) / 'hold.ready', Path(output) / 'hold.release'
    info = {'run_id': fixture.run_id, 'state_root': str(fixture.root), 'status': status, 'bound_s': bound_s,
            'containers': dict(fixture.registry.get('containers') or {}), 'network': fixture.m['network']['subnet'],
            'postgres': {'host': getattr(fixture, 'gateway', None), 'port': fixture.m.get('postgres_port')},
            'release_file': str(release), 'written_ns': time.time_ns()}
    ready.write_text(json.dumps(info, indent=1) + '\n')
    started = clock()
    while not release.exists() and clock() - started < bound_s:
        sleep(1)
    return {'held_s': round(clock() - started, 1), 'released_by': 'file' if release.exists() else 'bound',
            'bound_s': bound_s, 'ready_file': str(ready)}


class _Decided(Exception):
    """A scenario that decided without a fixture or a manifest (the observation verdict over a sample set)."""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--manifest', required=True, type=Path)
    parser.add_argument('--scenario', required=True)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    # Refuse to overwrite evidence of a prior run, including failed attempts.
    args.output.mkdir(parents=True, exist_ok=False)
    fixture = None
    started = time.time_ns()
    result = {'status': 'NOT_RUN', 'scenario': args.scenario, 'started_ns': started,
              'assertions': 0, 'processed': 0, 'skipped': 0}
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda number, frame: (_ for _ in ()).throw(Inconclusive('runner interrupted: ' + str(number))))
    try:
        if args.scenario == 'demo-observation-24h':
            # The box observation's verdict: --manifest names the sample set (its sampleset.json or its directory);
            # without one the run ends INCONCLUSIVE "no sample set". No fixture starts.
            import observation
            result.update(observation.scenario(args.manifest if args.manifest.exists() else None, args.output))
            if result['status'] == 'PASS': check_result(result)
            raise _Decided()
        manifest = json.loads(args.manifest.read_text())
        from core_contracts import validate_core_manifest
        validate_core_manifest(manifest, args.manifest)
        result['manifest_sha256'] = hashlib.sha256(args.manifest.read_bytes()).hexdigest()
        (args.output / 'manifest.json').write_bytes(args.manifest.read_bytes())
        result['harness_sources'] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                                     for p in sorted(Path(__file__).parent.glob('*.py'))}
        sources = args.output / 'harness-source'; sources.mkdir()
        for source in Path(__file__).parent.iterdir():
            if source.is_file() and source.suffix in {'.py', '.sh', '.md'}:
                shutil.copyfile(source, sources / source.name)
        if (Path(__file__).parent / 'java').is_dir():
            shutil.copytree(Path(__file__).parent / 'java', sources / 'java')
        hold_s = hold_seconds()
        import gateway_drills
        import md_drills
        import observation_drill
        import projection_drills
        import red_proofs
        import smoke_core
        gateway = gateway_drills.is_scenario(args.scenario)
        projection = projection_drills.is_scenario(args.scenario)
        critical = smoke_core.is_scenario(args.scenario)
        market = md_drills.is_scenario(args.scenario)
        red = red_proofs.is_scenario(args.scenario)
        observed = observation_drill.is_scenario(args.scenario)
        if not (args.scenario.startswith('core-') or gateway or projection or critical):
            raise Inconclusive('scenario is not implemented and cannot pass: ' + args.scenario)
        if args.scenario.startswith('core-boots-'):
            from core_scenarios import consecutive_boots
            count = int(args.scenario.rsplit('-', 1)[1])
            if not 1 <= count <= 20: raise Inconclusive('boot count must be 1..20')
            result.update(consecutive_boots(manifest, args.manifest, args.output, count))
        elif args.scenario in {'core-boot', 'core-smoke'}:
            from core_fixture import CoreFixture
            import core_scenarios
            fixture = CoreFixture(args.manifest)
            result['state_root'] = str(fixture.root)
            # core-boot checks the EMPTY genesis; core-smoke runs the genesis phases
            fixture.start(core_scenarios.SMOKE_PLAN if args.scenario == 'core-smoke' else None)
            result.update({'core-boot': core_scenarios.core_boot, 'core-smoke': core_scenarios.core_smoke}[args.scenario](fixture))
        elif gateway:
            # The gateway and stream drills: refused before any container when not implemented (exit non-zero)
            gateway_drills.check_scenario(manifest, args.scenario)
            from core_fixture import CoreFixture
            fixture = CoreFixture(args.manifest, drill=True)
            result['state_root'] = str(fixture.root)
            result.update(gateway_drills.scenario(fixture, args.scenario, args.output))
        elif projection:
            # The history projection drills: refused before any container when not implemented (exit non-zero)
            projection_drills.check_scenario(manifest, args.scenario)
            from core_fixture import CoreFixture
            fixture = CoreFixture(args.manifest, drill=True)
            result['state_root'] = str(fixture.root)
            result.update(projection_drills.scenario(fixture, args.scenario, args.output))
        elif critical:
            # The critical-path drills on the user-facing binaries: refused before any container when the kind cannot run them
            smoke_core.check_scenario(manifest, args.scenario)
            from core_fixture import CoreFixture
            fixture = CoreFixture(args.manifest, drill=True)
            result['state_root'] = str(fixture.root)
            result.update(smoke_core.scenario(fixture, args.scenario, args.output))
        elif market:
            # The market-data drills: refused before any container when the kind cannot run them
            md_drills.check_scenario(manifest, args.scenario)
            from core_fixture import CoreFixture
            fixture = CoreFixture(args.manifest, drill=True)
            result['state_root'] = str(fixture.root)
            result.update(md_drills.scenario(fixture, args.scenario, args.output))
        elif observed:
            # The short observation drill: refused before any container when the kind cannot run it
            observation_drill.check_scenario(manifest, args.scenario)
            from core_fixture import CoreFixture
            fixture = CoreFixture(args.manifest, drill=True)
            result['state_root'] = str(fixture.root)
            result.update(observation_drill.scenario(fixture, args.scenario, args.output))
        elif red:
            # The red proofs (history-fed oracles cannot PASS; one writer per table): refused before any container when the
            # kind cannot run them
            red_proofs.check_scenario(manifest, args.scenario)
            from core_fixture import CoreFixture
            fixture = CoreFixture(args.manifest, drill=True)
            result['state_root'] = str(fixture.root)
            result.update(red_proofs.scenario(fixture, args.scenario, args.output))
        elif args.scenario.startswith(('core-drill-', 'core-control-', 'core-red-')):
            # The core-topology drills, the controls and the two REDs; drill=True refuses a non-enforced ME
            from core_fixture import CoreFixture
            import core_drills
            fixture = CoreFixture(args.manifest, drill=True)
            result['state_root'] = str(fixture.root)
            result.update(core_drills.scenario(fixture, args.scenario, args.output))
        elif args.scenario.startswith(activation.PREFIX):
            # the activation cases at the current wire; each scenario owns and closes its fixture (members booted one by one)
            result.update(activation.scenario(args.manifest, args.scenario, args.output))
        else:
            raise Inconclusive('scenario is not implemented and cannot pass: ' + args.scenario)
        if result['status'] == 'PASS': check_result(result)
        elif result['status'] not in {'FAIL', 'INCONCLUSIVE'}:
            raise Inconclusive('unsupported scenario decision: ' + str(result['status']))
    except _Decided:
        pass
    except Violation as error:
        result.update(status='FAIL', error=str(error), traceback=traceback.format_exc())
        if getattr(error, 'defect', None):
            result['product_defect'] = error.defect
    except Exception as error:
        result.update(status='INCONCLUSIVE', error=str(error), traceback=traceback.format_exc())
    finally:
        if fixture and locals().get('hold_s'):
            try:
                result['hold'] = hold_point(fixture, args.output, result['status'], hold_s)
            except Exception as error:
                result['hold'] = {'error': str(error)[:300]}
        if fixture:
            fault_name = {'core-boot': 'core-boot.json', 'core-smoke': 'core-smoke.json'}.get(args.scenario)
            if fault_name and (fixture.root / fault_name).is_file():
                witness = json.loads((fixture.root / fault_name).read_text())
                (args.output / fault_name).write_text(json.dumps(witness, indent=2) + '\n')
                result['fault_evidence'] = str(args.output / fault_name)
                result['known_product_red'] = witness.get('known_product_red', False)
                result['observed_money'] = witness.get('after_fault_money', witness.get('baseline_money'))
            try:
                fixture.close()
                result['teardown'] = 'COMPLETE_OWNED_RESOURCES_ONLY'
            except Exception as error:
                result.update(status='INCONCLUSIVE', teardown_error=str(error))
            # An s17 genesis leaves its audit; the run dir gets the activation record (evidence only)
            if (fixture.root / 'audit.json').is_file() and not (args.output / 'rc2-activation-record.json').exists():
                try:
                    import release_cut
                    shutil.copyfile(fixture.root / 'audit.json', args.output / 'audit.json')
                    for later in sorted(fixture.root.glob('audit-life*.json')):     # A later core life's audit
                        shutil.copyfile(later, args.output / later.name)
                    # One final record per core life (A04 regenesis has two genesisIds by design)
                    records = release_cut.write_activation_records(args.output, state_root=fixture.root)
                    record = max((r for r, _ in records), key=lambda r: release_cut.STATUS_ORDER.index(r['status']))   # the worst life
                    result['activation_record'] = {'status': record['status'], 'refusals': record['refusals'],
                                                   'life': record['life']}
                    result['activation_records'] = [{'life': r['life'], 'file': path.name, 'status': r['status'],
                                                     'refusals': r['refusals']} for r, path in records]
                except Exception as error:
                    result['activation_record'] = {'status': 'ERROR', 'error': str(error)[:300]}
            commands = fixture.root / 'commands.jsonl'
            if commands.exists():
                # A row may declare exit codes that are evidence (a probe's REFUSED/UNKNOWN), judged by the scenario.
                rows = [json.loads(line) for line in commands.read_text().splitlines()]
                result['child_exit_codes'] = [0 if r['exit_code'] in r.get('accepted_exit_codes', [0]) else r['exit_code']
                                              for r in rows]
                if result['status'] == 'PASS':
                    try: check_result(result)
                    except Exception as error: result.update(status='INCONCLUSIVE', error=str(error))
        result['elapsed_ns'] = time.time_ns() - started
        (args.output / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
        print(json.dumps(result, indent=2))
    return 0 if result['status'] == 'PASS' else 1 if result['status'] == 'FAIL' else 2


if __name__ == '__main__':
    sys.exit(main())
