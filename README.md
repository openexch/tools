# Open Exchange tools

Probe, simulation and test tooling for Open Exchange. Nothing here runs on the money path: these tools drive, observe or check the engines from the outside.

Status: prerelease, see the [releases page](https://github.com/openexch/tools/releases). Not for production.

User documentation (architecture, configuration, operations): https://openexchange.dev/docs

## Where this fits

These repositories make up Open Exchange v1:

| Repo | Role |
|---|---|
| `match` | Matching engine, Aeron Raft cluster (Java) |
| `core` | Order and ledger core: order lifecycle, risk, holds and ledger in one Aeron cluster (Java) |
| `cluster-kit` | Shared cluster machinery for both engines (Java) |
| `cluster-tools` | Cluster client, ME forwarder, settlement bridge, projectors (C++) |
| `gateway` | REST API, WebSocket streams, market data and order history (C++) |
| `trading-ui` | Web trading screen |
| `tools` | This repo |

The live demo runs this stack. To run it on one machine, see [openexchange](https://github.com/openexch/openexchange).

## Contents

| Directory | What it is | Target | Language |
|---|---|---|---|
| [`runtime-e2e/`](runtime-e2e/README.md) | Isolated Docker acceptance harness: runs pinned, already-built artifacts, injects faults, judges money and order state with oracles | v1 core topology | Python, Java probes |
| [`market-sim/`](market-sim/README.md) | Agent-based market simulator and demo canary with a health endpoint | the gateway's REST API and user stream | Go |
| [`money-check/`](money-check/README.md) | Read-only money invariant checker (conservation, locked equals open holds, every hold on a live order, non-negativity) | the core (both sides from the core and its money history) | Python |
| [`obs-sampler/`](obs-sampler/README.md) | Read-only observation sampler, one per host; its sample files are judged offline by `runtime-e2e/observation.py` | any host of the core topology | Go |
| `tb-bench/` | TigerBeetle two-phase benchmark driver kept from the ledger evaluation | a TigerBeetle cluster | Java |

## Build and test

```bash
# Go tools (Go 1.23+, see each go.mod)
(cd market-sim && go build -o market-sim . && go test ./...)
(cd obs-sampler && go build -o obs-sampler . && go test ./...)

# Python tools: standard library only
python3 -m unittest discover -s runtime-e2e -p 'test_*.py'
(cd money-check && python3 -m unittest test_money_check)

# TigerBeetle bench (Java 21, Maven); the client is pinned to TigerBeetle 0.17.9 in pom.xml
mvn -f tb-bench/pom.xml package
java -jar tb-bench/target/tb-bench.jar help
```

The `runtime-e2e` unit tests need no Docker; running scenarios does. See [runtime-e2e/README.md](runtime-e2e/README.md).

## License

Apache License 2.0. See [LICENSE](LICENSE).
