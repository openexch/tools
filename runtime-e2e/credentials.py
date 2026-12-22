# SPDX-License-Identifier: Apache-2.0
"""Per-run session keys for the core topology.

Every run mints fresh 32-byte secrets. Both tables use the v1 key spec of the cluster-kit
authenticator: ``keyId:CLASS:secretHex::users=*`` entries joined by ``;``. The users
field is mandatory and ``users=*`` is the only any-user form (a key with no users field fails the load);
every fixture principal is any-user. Clients receive one ``keyId:CLASS:secretHex`` credential (unchanged).
The ME table holds classes FORWARDER and ADMIN, one REPLICA key per member (the member's own ME_AUTH_CREDENTIAL, presented
to its peers' archives) and GATEWAY keys for the ME journal archive's readers: the probe's journal reader, each bridge
(ME_JOURNAL_READER_CREDENTIAL) and the market-data slot (SETTLEMENT_JOURNAL_READER_KEY_IDS names exactly these). The
core table holds one REPLICA key per member too (CORE_AUTH_CREDENTIAL) and the money projector's reader key; the replica's
own REPLICA key is minted only for a manifest that runs the replica. Evidence carries key ids and classes
only; ``secrets()`` is what the fixture redacts from every retained log.
"""
import secrets

AE_CLASSES = {'GATEWAY', 'FORWARDER', 'BRIDGE', 'ADMIN', 'TOOL', 'TREASURY', 'REPLICA'}
ME_CLASSES = {'FORWARDER', 'ADMIN', 'GATEWAY', 'REPLICA'}

# (principal, cluster, class, keyId). keyIds are fixed per principal so evidence is comparable across
# runs; only the secrets change. shadow0 (the replica) gets its key only when the manifest runs it (REPLICA_PRINCIPAL).
PRINCIPALS = [
    ('probe-gateway', 'ae', 'GATEWAY', 11), ('probe-admin', 'ae', 'ADMIN', 12), ('probe-tool', 'ae', 'TOOL', 13),
    ('probe-forwarder', 'ae', 'FORWARDER', 14),
    ('fwd0', 'ae', 'FORWARDER', 21), ('fwd1', 'ae', 'FORWARDER', 22),
    # each core member's own REPLICA key: its CORE_AUTH_CREDENTIAL, presented to its peers' archives
    ('ae0', 'ae', 'REPLICA', 42), ('ae1', 'ae', 'REPLICA', 43), ('ae2', 'ae', 'REPLICA', 44),
    # the money projector's reader key on the core archives; the core fixes its id (CoreAuth.MONEY_READER_ID)
    ('projector', 'ae', 'GATEWAY', 2147483647),
    ('bridge0', 'ae', 'BRIDGE', 31), ('bridge1', 'ae', 'BRIDGE', 32),
    ('fwd0', 'me', 'FORWARDER', 121), ('fwd1', 'me', 'FORWARDER', 122), ('probe-admin', 'me', 'ADMIN', 112),
    # the JournalProbe dump's reader key on the ME journal archive (a GATEWAY key named in SETTLEMENT_JOURNAL_READER_KEY_IDS)
    ('probe-journal', 'me', 'GATEWAY', 113),
    # each bridge's reader key on the ME journal archive: ct-bridge's ME_JOURNAL_READER_CREDENTIAL (keyId:GATEWAY:secretHex)
    ('bridge0', 'me', 'GATEWAY', 151), ('bridge1', 'me', 'GATEWAY', 152),
    # each ME member's own REPLICA key: its ME_AUTH_CREDENTIAL, presented to its peers' member archives
    ('me0', 'me', 'REPLICA', 141), ('me1', 'me', 'REPLICA', 142), ('me2', 'me', 'REPLICA', 143),
]
REPLICA_PRINCIPAL = ('shadow0', 'ae', 'REPLICA', 41)
RESERVED = {'shadow0': 'this manifest runs no replica (slot_artifacts.shadow0 null): no REPLICA key is minted'}
# The gateway and stream slots (minted only for a manifest that runs them): one GATEWAY key each. A stream serves
# exchange-wide order events (the replay query needs an any-user principal), so its key is a GATEWAY key with users=*, as
# every fixture key is. The gateway_stub (the test-only HTTP shim) runs in gw0/gw1 on the slot's own key.
# Each gateway also holds a TREASURY key (the gateway's treasury lane: deposit and withdraw on their own TREASURY
# session); like every key of the table it sits in CORE_AUTH_KEYS on all three members.
GATEWAY_PRINCIPALS = [('gw0', 'ae', 'GATEWAY', 51), ('gw1', 'ae', 'GATEWAY', 52), ('st0', 'ae', 'GATEWAY', 53),
                      ('st1', 'ae', 'GATEWAY', 54), ('gw0-treasury', 'ae', 'TREASURY', 55),
                      ('gw1-treasury', 'ae', 'TREASURY', 56)]
# The projection slots (minted only for a manifest that runs them): one GATEWAY key each, the class of the projector's
# head probe (an any-user order-event query), as a stream's key is
PROJECTION_PRINCIPALS = [('pj0', 'ae', 'GATEWAY', 57), ('pj1', 'ae', 'GATEWAY', 58)]
# The market-data slot (minted only for a manifest that runs it): one GATEWAY key on the ME, the class the ME admits for
# market data (egress only, no ingress but the keepalive)
MARKETDATA_PRINCIPALS = [('md0', 'me', 'GATEWAY', 131)]
# The principals whose GATEWAY key may read the ME journal archive (SETTLEMENT_JOURNAL_READER_KEY_IDS), when minted
JOURNAL_READERS = ('probe-journal', 'bridge0', 'bridge1', 'md0')
# The principals whose GATEWAY key may read the core archives (CORE_ARCHIVE_READER_KEY_IDS), when minted
CORE_JOURNAL_READERS = ('projector', 'pj0', 'pj1')
# Which of the ME's journal readers are the settlement bridges (SETTLEMENT_JOURNAL_BRIDGE_KEY_IDS)
JOURNAL_BRIDGES = ('bridge0', 'bridge1')
# A user API key of the gateway's api-key auth mode (GATEWAY_API_KEYS_FILE, one ``key:userId`` per line): 32 random
# bytes as 64 hex characters (the gateway's floor is 16 characters)
API_KEY_BYTES = 32


class KeyRing:
    def __init__(self, secret_source=None, replica=False, gateway=False, projection=False, marketdata=False):
        source = secret_source or (lambda: secrets.token_bytes(32))
        self.source = source
        self.keys = {}
        self.user_keys = {}
        self.gateway = gateway
        self.reserved = {} if replica else dict(RESERVED)
        for principal, cluster, cls, key_id in (PRINCIPALS + ([REPLICA_PRINCIPAL] if replica else [])
                                                + (GATEWAY_PRINCIPALS if gateway else [])
                                                + (PROJECTION_PRINCIPALS if projection else [])
                                                + (MARKETDATA_PRINCIPALS if marketdata else [])):
            if cls not in (AE_CLASSES if cluster == 'ae' else ME_CLASSES):
                raise ValueError(f'{principal}: class {cls} not valid on {cluster}')
            secret = source()
            if len(secret) != 32:
                raise ValueError('a session secret must be 32 bytes')
            self.keys[(principal, cluster)] = (key_id, cls, secret.hex())
        ids = [(c, k) for (_, c), (k, _, _) in self.keys.items()]
        if len(set(ids)) != len(ids):
            raise ValueError('duplicate key id within one cluster')

    def table(self, cluster):
        return ';'.join(f'{k}:{c}:{s}::users=*' for (_, cl), (k, c, s) in sorted(self.keys.items(), key=lambda i: i[1][0])
                        if cl == cluster)

    def credential(self, principal, cluster):
        key_id, cls, secret = self.keys[(principal, cluster)]
        return f'{key_id}:{cls}:{secret}'

    def journal_reader_key_ids(self):
        """SETTLEMENT_JOURNAL_READER_KEY_IDS: the ME GATEWAY key ids of the minted JOURNAL_READERS, comma-joined, sorted."""
        return self._journal_key_ids(JOURNAL_READERS, 'me')

    def core_journal_reader_key_ids(self):
        """CORE_ARCHIVE_READER_KEY_IDS: the core GATEWAY key ids of the minted CORE_JOURNAL_READERS, comma-joined, sorted."""
        return self._journal_key_ids(CORE_JOURNAL_READERS, 'ae')

    def journal_bridge_key_ids(self):
        """SETTLEMENT_JOURNAL_BRIDGE_KEY_IDS: the ids of journal_reader_key_ids() that the settlement bridges present."""
        return self._journal_key_ids(JOURNAL_BRIDGES, 'me')

    def _journal_key_ids(self, principals, cluster):
        ids = sorted(self.keys[(p, cluster)][0] for p in principals if (p, cluster) in self.keys)
        if any(self.keys[(p, cluster)][1] != 'GATEWAY' for p in principals if (p, cluster) in self.keys):
            raise ValueError('a journal reader key must be of class GATEWAY')
        return ','.join(str(i) for i in ids)

    def secrets(self):
        return {secret for _, _, secret in self.keys.values()} | set(getattr(self, 'user_keys', {}).values())

    def api_keys(self, users):
        """The gateway API key of each user (minted on first use, then fixed for the run): {user: key}. Only a keyring
        of a manifest that runs the gateway slots mints them."""
        if not self.gateway:
            raise ValueError('this manifest runs no gateway slot: no user API key is minted')
        out = {}
        for user in users:
            if type(user) is not int or user < 1:
                raise ValueError('a user id is a positive integer: ' + repr(user))
            if user not in self.user_keys:
                secret = self.source()
                if len(secret) != API_KEY_BYTES:
                    raise ValueError('an API key is 32 random bytes')
                self.user_keys[user] = secret.hex()
            out[user] = self.user_keys[user]
        return out

    def api_keys_file(self, users):
        """The text of GATEWAY_API_KEYS_FILE for ``users``: one ``key:userId`` per line, sorted by user."""
        keys = self.api_keys(users)
        return ''.join(f'{keys[u]}:{u}\n' for u in sorted(keys))

    def evidence(self):
        """Key ids and classes only; never a secret."""
        rows = [{'principal': p, 'cluster': c, 'key_id': k, 'class': cls}
                for (p, c), (k, cls, _) in sorted(self.keys.items())]
        out = {'keys': rows, 'reserved': dict(getattr(self, 'reserved', RESERVED))}
        if getattr(self, 'gateway', False):
            out['api_key_users'] = sorted(self.user_keys)
        return out


def redact(text, values):
    for value in values:
        text = text.replace(value, '<redacted>')
    return text
