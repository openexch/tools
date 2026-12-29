# money-check

Read-only money invariant checker of the Open Exchange core. `money_check.py` reads the core's ledger, the core's own
order snapshot and the money history, judges the invariants below and exits non-zero when one breaks or cannot be
judged. It runs read-only snapshot commands and SELECTs; it never writes.

There is one ledger source, the core, and no flag that chooses one. Exactly one funding source
(`--money-history-dsn` or `--funding-file`) must be named; a command line without one is refused.

Python 3, standard library only.

## The core expected side

Both sides come from the core, each read by its own process, both from the core's `core-bridge.jar`
(`--core-bridge-jar`), re-hashed against `--core-bridge-sha256` before any read:

- the ledger: `java -jar core-bridge.jar dump` with a TOOL key: balances, per-order holds, all as they were at
  one log position;
- the expected holds: the core's own order snapshot for every user, `java -jar core-bridge.jar order-dump` with an ADMIN
  key.

Both answers are read strictly: a key that is not the program's, a missing key, a value that is not an integer where one
is due, a second line, or an order count that is not the rows' is an operational error (exit 1), never a judged state.

Stability is defined by content: the tool reads dump, orders, funding, dump, orders, funding and judges only when both
dumps, both order snapshots and both funding reads are equal (the funding source is read inside the window, so a deposit
next to the reads is never judged against a dump of another instant). Otherwise the attempt is UNSTABLE and it reads
again after `--stable-wait-ms` (default 1000, `MONEY_CHECK_STABLE_WAIT_MS`), up to `--stable-retries` attempts (default
5, `MONEY_CHECK_STABLE_RETRIES`). It never reports a mismatch from two instants.

While trading runs no two reads are equal, so from the second attempt on the sweep is also judged by position
(`"judged_by": "position"`, only with `--money-history-dsn`). The balances of one dump are the core's at one log
position, and `journalSeq` is the money journal's position there. The deposits and withdrawals are summed up to that
position, after waiting up to 30 s for the history to reach the head (`core_journal_seq`) read just after the dump. An
attempt whose dump found no single position (exit 5) counts and is not judged. A settlement moves money between
accounts and never changes an asset's total, so conservation is exact at that position, and so is non-negativity. The hold checks
compare reads of different positions: they judge the orders and balances that are the same on both sides of the read they
are compared with, name how many (`judged`) and how many moved (`moving`), and are `PARTIAL` when any moved.
`core_counters` is `PARTIAL` while commands are in flight. A difference is `VIOLATED` when three attempts in a row show
it, a negative balance at once. The status is `OK` when conservation and non-negativity passed and nothing differs.

The invariants, exact for every user: conservation per asset against the core's own deposits and withdrawals (the money
history, `--money-history-dsn`, or `--funding-file` written from it; the money history is judged only when it is at the
core's money journal head, `core_journal_seq` of `--core-metrics`, an integer on every member: behind the head, or
with no head read on any member, conservation is INDETERMINATE; a funding file carries the history's journal head it
was read at as `"head"` and is refused without it; see "A money
history cut by age retention" below); locked equals the sum of holds; every hold belongs to a live order (else a
`residual hold: user <u> asset <a> <amount>`); every live order's hold equals the value recomputed from its fields (SELL
remaining; an unfilled priced BUY price x remaining; a partly filled BUY at least price x remaining and at most its hold
amount, since a fill below the limit keeps the price improvement held until the order ends); `--zero-hold-users` hold
nothing; non-negativity; `core_pending_commands` and `core_release_backlog` are 0 on every member (`--core-metrics`).

This compares the core with itself and with the tool's own recomputation; it is not the fixture oracle. Every check is
exact at a quiesce point; judged by position, conservation and non-negativity are. The output says which it was.

```bash
python3 -I money-check.pyz --core-bridge-jar /opt/oe/core/core-bridge.jar --core-bridge-sha256 <64 hex> \
    --core-addresses 10.0.0.1,10.0.0.2,10.0.0.3 --core-port-base 9300 --local-host 10.0.0.9 \
    --driver-mode external --aeron-dir /dev/shm/aeron \
    --tool-key-file ~/.oe/tool.key --admin-key-file ~/.oe/admin.key \
    --money-history-dsn "host=127.0.0.1 dbname=oe_money user=obs" \
    --core-metrics http://10.0.0.1:9306/metrics,http://10.0.0.2:9306/metrics,http://10.0.0.3:9306/metrics \
    --zero-hold-users 900000-900999 --json
```

A money history cut by age retention: the money projector's schema can delete old movements
(`money_history_prune_v2`). In the transaction that deletes them it adds the sums of the deleted deposits and withdrawals
to `money_journal_pruned_totals`, and the check reads those totals in the same statement (one snapshot) as the stored
rows and adds them: conservation is the same number before and after a delete. The conservation line then carries
`pruned` and a note, `N deposits and withdrawals at or below journal seq X come from the pruned totals`. A history that
was cut without totals (`money_journal_pruned.totals_unknown_through > 0`, an adopted database) is INDETERMINATE:
nothing computed from what is left would be exact. So is a mark or totals that do not fit the stored rows, read in the same
statement: the first stored journal seq is not the mark plus one (rows missing above the mark, or a history rebuilt
under an earlier mark), or totals exist while the mark is 0. The login of `--money-history-dsn` needs SELECT on `money_journal`,
`money_journal_pruned` and `money_journal_pruned_totals` (a schema without the last two is read as before). A funding
file is `{"head": <journal seq>, "<assetId>": {"deposits": n, "withdrawals": n}, ...}`; written from such a history it
must include the totals in its sums and may carry the mark as `"pruned"` (`{"through_seq", "movements",
"totals_unknown_through"}`). Any other key, a missing field or a number that is not an integer refuses it (exit 1).

A money history that begins later: when its database is lost and no member's journal holds the first movements any more,
an operator can record once where the history begins (the projector's `MoneyHistoryStart`). The check then reads
`money_history_start` and `money_history_start_totals` in the same statement. Until the core's own totals were accepted,
conservation is INDETERMINATE and the reason names where the history begins. Afterwards it is judged to the last unit as
amount at the start + deposits - withdrawals. A difference older than the accepted totals cannot be found by anybody, so
the conservation line, passed or failed, always says `cannot be proven before <time>`, the answer carries
`history_start` (`{"first_seq", "first_time_us", "totals_seq", "proven_from_us"}`, the last two `null` until totals were
accepted), and each `per_asset` row carries `at_start`, 0 for an asset listed after the totals were accepted. A history
from the first movement has none of the three. A start that does not fit the stored rows, the retention mark or the
catalog is INDETERMINATE. A funding file cannot carry a start: written from such a history, its mark has
`totals_unknown_through` above 0 and it is not judged. The login also needs SELECT on the two tables.

Both work together: while trading runs, a history that begins later is judged by position too, with the same line, key
and `at_start`. Before the totals were accepted the answer is INDETERMINATE after two clean attempts and its `per_asset`
totals are the core's at `judged_at.core_journal_seq`, the ones an operator can accept.

The answers are read strictly: each program prints one JSON document with exactly its keys (a key named twice in one
object refuses); every number is an integer; an order's `status`, `side`, `type` and `tif` are names of the core's
schema; an order, a balance (user, asset) or a hold (order, user, asset) named twice refuses. Each is an operational
error (exit 1), never a guess. The jar is copied into a private directory (0700, the copy 0600) and hashed there, and
the copy is what both reads run.

Required: `--core-bridge-jar` and `--core-bridge-sha256`, `--core-addresses`, `--core-port-base`, `--local-host`, `--driver-mode` (`embedded`,
or `external` with `--aeron-dir`; both reads get `COREDUMP_DRIVER_MODE`), the two key
files (`keyId:CLASS:secretHex`, mode 600: a key file readable by others is refused), exactly one funding source, and
`--core-metrics` (every member's `/metrics`).
Optional: `--core-port-stride` (100), `--core-timeout` (40 s per read), `--java` and `--jvm-opt` (default: the three
`--add-opens` options Aeron needs on Java 21), `--psql`. An unknown or abbreviated flag is a usage error, exit 64 (this includes `--store` and the flags of the retired Redis and OMS stack).

Output (`--json`): one object. Every judged sweep (`OK`, `VIOLATED`, `INDETERMINATE`) carries `judged_at`
(`{"core_journal_seq", "history_head"}`: the core's money journal head, the max over the members' `core_journal_seq`,
and the money history's head read inside the stable window; `null` where one was not read). It carries `per_asset`, one
row per asset in the balances or the funding, sorted: `{"assetId", "total", "deposits", "withdrawals"}` (`total` is
available + locked over every user), also when conservation could not be judged (the numbers are shown, not judged);
`OK` always has it, non-empty: a core and a history with no asset at all is INDETERMINATE ("nothing to judge"). `OK`
requires both heads to be integers and `history_head >= core_journal_seq`.

Exit codes in this mode: `0` green (status `OK`: every check was judged and passed; with `judged_by` `position` the hold
checks may be `PARTIAL`), `2` an invariant was violated
(`VIOLATED`), `3` UNSTABLE through every attempt, `4` INDETERMINATE (nothing violated, and at least one check could not
be judged: the money history behind the core's journal head, a counter missing on a member; the check's reason says
which), `1` operational error (a missing setting, the core unreachable, `CoreDump timeout`: CoreDump's own exit 3 is
mapped to 1, never to 3). Only `0` is green; `--zero-hold-users` is the one check that exists only when its flag is given
(the observation verdict requires it in each quiesce document when `OBS_ZERO_HOLD_USERS` is set).

`python3 -I money-check.pyz --describe` prints one JSON object, what the package manifest is written from: the interfaces
it serves (`provides`) and reads (`requires`, an inclusive `[min, max]` range each: the core money schema its order names
are taken from, core-bridge.jar's `dump` and `order-dump` answers, the members' `/metrics`, the money projector's
tables), the sha256 of that money schema, and the environment keys it reads (`settings`).

## Tests

```bash
python3 -m unittest test_money_check
```

The order names are pinned to one core money schema (`MONEY_SCHEMA` in `core_expected.py`). `fetch_money_schema.sh <file>`
fetches that file; with `MONEY_CHECK_SCHEMA_XML=<file>` the tests compare its sha256, version and enum names with the pin
(CI always does; without it those cases skip).

## CoreDump

`CoreDump` is `com.openexchange.core.bridge.CoreDump` in the `core` repo. It needs `COREDUMP_DRIVER_MODE` (`embedded`: its
own driver in `/dev/shm/aeron-aedump-<pid>`, deleted on exit; `external`: the aeronmd at `AERON_DIR`), the core's address
(`BRIDGE_CORE_CLUSTER_ADDRESSES`, `BRIDGE_CORE_PORT_BASE`, `BRIDGE_LOCAL_HOST`) and a TOOL credential in
`CORE_AUTH_CREDENTIAL`; money-check sets all of them from its flags. It prints one JSON document and exits `0`, `1` when the
start is refused, `3` when 30 s pass without an answer,
`4` when the core refuses the read, or `5` when money moved faster than one position could be read (money-check counts that
attempt as UNSTABLE and reads again):

```json
{
  "balances": [{"userId": 900001, "assetId": 0, "available": 900, "locked": 100}],
  "holds":    [{"orderId": 111, "userId": 900001, "assetId": 0, "remaining": 100}],
  "consumePosition": 88231,
  "lastAppliedTradeId": 45012,
  "journalSeq": 512004,
  "asOfLogPosition": 73400320,
  "ledgerChangedAt": 73399808
}
```

`asOfLogPosition` is the position the whole ledger was read at, also when money moved during the read; `ledgerChangedAt` is
the position of the last change of a balance or a hold. The requests do not change core state.

### Empty catalog checks

A recorded catalog requires the same genesis ID and asset count from the history
and every core member, with the journal enabled. Supply a distinct metrics
URL for each member. Catalog member IDs must cover 0 through N-1 exactly once. The database role also needs SELECT
on money_catalog (granted by V007). Two stable reads include this identity and
the history head. The first retained sequence and the row count must cover
every sequence above the retention mark through that head. At position zero the balances, holds and live orders must be
empty. Only then can declared assets with no movements appear with zero totals.
The JSON answer includes catalog_genesis_id for comparison with the activation.
Legacy empty histories remain indeterminate.
