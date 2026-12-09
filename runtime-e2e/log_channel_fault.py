# SPDX-License-Identifier: Apache-2.0
"""Drop only an owned follower's log UDP port, leaving consensus/HTTP intact."""
import hashlib
from pathlib import Path

from contracts import Inconclusive, Violation
from core_fixture import LABEL


# The port kinds a filter names (never a raw number): the log channel (offset 4) of a member, and the archive control
# channel (offset 1) of a member or of the replica. The archive rule leaves loopback alone, so a member's own consensus
# module and services keep their archive while every other process's control requests are dropped.
PORT_KINDS = {'log': 4, 'archive': 1}
REPLICA_TARGET = 'shadow0'


def filter_arguments(manifest, target, action, port_kind='log'):
    """iptables arguments for a UDP drop on INPUT in ``target``'s own namespace. ``port_kind`` is ``log`` (an engine
    member) or ``archive`` (an AE member or the replica, ``shadow0``, whose ports sit at ``ae_base + 3 x stride``)."""
    if port_kind not in PORT_KINDS:
        raise Violation('unknown port kind ' + repr(port_kind) + '; kinds: ' + ', '.join(sorted(PORT_KINDS)))
    members = {e + str(i) for e in ('me', 'ae') for i in range(3)}
    if target == REPLICA_TARGET:
        if port_kind != 'archive':
            raise Violation('the replica has no log port to filter; its port kind is archive')
    elif target not in members:
        raise Violation('log filter requires an explicit fixture engine member')
    if action not in {'add', 'delete', 'counters'}:
        raise Violation('unsupported log filter operation')
    if action == 'counters': return ['-L', 'INPUT', '-n', '-v', '-x']
    ports = manifest['ports']
    if target == REPLICA_TARGET:
        import core_contracts
        port = ports['ae_base'] + core_contracts.REPLICA_SLOT * ports['stride'] + PORT_KINDS['archive']
    else:
        port = ports[target[:2] + '_base'] + int(target[2:]) * ports['stride'] + PORT_KINDS[port_kind]
    loopback = ['!', '-i', 'lo'] if port_kind == 'archive' else []
    return ['-w', '2', '-A' if action == 'add' else '-D', 'INPUT', '-p', 'udp', *loopback,
            '--dport', str(port), '-j', 'DROP']


def log_filter(fixture, target, action, port_kind='log'):
    arguments = filter_arguments(fixture.m, target, action, port_kind)
    cid = fixture.registry['containers'][target]
    target_state = fixture.inspect('container', cid)
    if not target_state['State']['Running']:
        raise Inconclusive(f'log filter target {target} is not running (exit code {target_state["State"]["ExitCode"]}): '
                           f'a stopped container has no network namespace to filter in')
    if target_state['HostConfig']['NetworkMode'] != fixture.registry['network_id']:
        raise Inconclusive('log filter target is not in its owned private network')
    fixture.inspect('network', fixture.registry['network_id'])
    helper = fixture.m.get('netfilter_helper')
    if not helper: raise Inconclusive('hash-pinned netfilter helper required')
    root = Path(helper['path']).resolve()
    for name, entry in helper['files'].items():
        source = (root / name).resolve()
        if not source.is_relative_to(root) or hashlib.sha256(source.read_bytes()).hexdigest() != entry['sha256']:
            raise Violation('netfilter helper digest or path mismatch')
    name = 'log-filter'
    if name in fixture.registry['containers']: raise Violation('another filter helper is active')
    # NET_ADMIN/NET_RAW apply only inside the already-owned target's namespace.
    # No host PID/network namespace, writable host mounts, or privileged mode.
    argv = ['docker', 'create', '--name', fixture.run_id + '-' + name,
        '--network', 'container:' + cid, '--label', LABEL + '=' + fixture.run_id,
        '--label', LABEL + '.token=' + fixture.token, '--user', '0', '--read-only',
        '--cap-drop', 'ALL', '--cap-add', 'NET_ADMIN', '--cap-add', 'NET_RAW',
        '--security-opt', 'no-new-privileges', '--pids-limit', '16', '--memory', '64m',
        '--memory-swap', '64m', '--cpus', '0.25', '--tmpfs', '/tmp:rw,nosuid,size=1m',
        '--log-opt', 'max-size=1m', '--log-opt', 'max-file=1',
        '--env', 'XTABLES_LIBDIR=/tool/extensions', '--env', 'XTABLES_LOCKFILE=/tmp/xtables.lock',
        '--mount', 'type=bind,src=' + str(root) + ',dst=/tool,readonly',
        '--entrypoint', '/tool/ld.so', fixture.m['image'], '--library-path', '/tool',
        '/tool/iptables-legacy', *arguments]
    helper_id = fixture.command(argv).stdout.strip()
    fixture.registry['containers'][name] = helper_id; fixture.save()
    try:
        fixture.inspect('container', helper_id)
        output = fixture.command(['docker', 'start', '-a', helper_id], timeout=15)
        state = fixture.inspect('container', helper_id)['State']
        if state['Running'] or state['ExitCode'] != 0:
            raise Inconclusive('netfilter helper did not finish successfully')
        return output.stdout
    finally:
        fixture.inspect('container', helper_id)
        fixture.command(['docker', 'rm', '-f', helper_id])
        del fixture.registry['containers'][name]; fixture.save()
