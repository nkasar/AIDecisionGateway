# Disaster recovery

How to back up the gateway, restore it, check the restore and rotate its keys (P3.7). The commands are for the durable
compose stack. `scripts/dr.ps1` does each step and is the rehearsal; a real deployment runs the same steps with its own
credentials, a secrets store for keys, and encrypted off-site storage for backups.

## What has to survive

| State | Where | Lost without a backup? | Backed up as |
|---|---|---|---|
| Registry: agents, tools, grants, consents, its event chain | PostgreSQL `registrydb` | yes | `pg_dump` (`registrydb.dump`) |
| Decision audit chain | PostgreSQL `auditdb` | yes, and it is the evidence | `pg_dump` (`auditdb.dump`) |
| Kill switches | PostgreSQL `auditdb` (table `kill_switch`), with a copy in Redis | yes | `pg_dump` (`auditdb.dump`) |
| Approvals and their event chain | PostgreSQL `approvaldb` | yes | `pg_dump` (`approvaldb.dump`) |
| OpenFGA model and tuples (relationships, consents) | PostgreSQL `openfga` | yes (the seed only fills an empty store) | `pg_dump` (`openfga.dump`), and JSON through the API (`openfga.json`) |
| Limits, run ledger, DPoP replay cache | Redis | no, they refill | RDB snapshot (`redis.rdb`) |
| STS token-signing keys | volume `sts-keys` | tokens already issued stop verifying | copy of the volume |
| Grant-signing key of the approval service | volume `approval-keys` | open approval grants stop verifying | copy of the volume |
| Policy bundle signing key | CI secret `POLICY_SIGNING_KEY` (public key in `policies/`) | bundles can't be signed | the secrets store's own backup |
| Manifests, Cedar policies, FGA model and seed tuples | git | no | git |

Redis is the only store that may come back empty: limits and the run ledger refill, and an empty DPoP replay cache
only allows a proof that is already past its 5 minute window to be replayed for the rest of that window. Its copy
of the kill switches is refilled from PostgreSQL. After a restore, compare the engaged switches (`GET /v1/killswitch`)
with the incident log: one engaged after the backup is missing, and one released after it is back.

## Back up

```powershell
./scripts/dr.ps1 backup -Dir backups/2026-12-14
```

The script takes a consistent `pg_dump` of each database (PostgreSQL dumps one database in one snapshot), exports
OpenFGA's model and tuples through its API, snapshots Redis and copies both key volumes. `backup.json` records the
time, the row count of every table and the audit chain's head, so a restore can be checked against it.

Run it at least daily, and before every upgrade. The databases are small: about 1 KB per audited decision.

**Note:** the decision audit is written in batches (P3.7) and a decision is permitted only once its record is
committed. A backup therefore holds every decision whose answer was sent before the dump started. The exception is an
audit store outage: tier 0-1 calls, refusals and stopping traffic go ahead, and their records wait in the decision
services until the store works again (metric `gateway.audit.waiting`). Take the backup once it reads 0.

## Restore

```powershell
./scripts/dr.ps1 restore -Dir backups/2026-12-14
```

1. **Stop** everything that holds a connection or caches state: the decision services, both proxies, the registry,
   the approval service, the STS, OpenFGA, the registry UI and the load balancer. PostgreSQL and Redis keep running.
2. **Databases:** for each of the four, `dropdb --force`, `createdb`, `pg_restore --exit-on-error`.
3. **Redis:** stop it, put `redis.rdb` in its data directory as `dump.rdb`, start it.
4. **Keys:** copy the key folders back into the stopped STS and approval containers' volumes.
5. **Start** the stack and wait until it is healthy.
6. **Verify** (next section). The script stops with exit code 1 if anything is missing.

For a restore onto a new server, start PostgreSQL and Redis there first (`docker compose up -d postgres redis`),
then run the restore: it creates the databases itself.

If only OpenFGA's datastore is lost (another datastore, or a version that can't read the dump), restore the store
from `openfga.json` with the `fga` CLI (`fga store import`) or the API: write the latest model, then the tuples, 100
at a time. The PDP finds the store by name.

## Verify a restore

```powershell
./scripts/dr.ps1 verify -Dir backups/2026-12-14
```

- **The decision audit chain** (`GET /v1/audit/verify`): every record's hash covers the one before it, so one missing,
  changed or reordered record breaks it. It must be valid and hold at least the backup's record count.
- **The registry event chain** (`GET /v1/events:verify` on the registry).
- **Every table** has at least as many rows as in `backup.json` (the stack is running again, so tables can only grow).
- The approval service's event chain is checked the same way through its own `GET /v1/events:verify` (it needs a
  user with MFA, so the script leaves it to the person running the restore).

## The rehearsal

```powershell
./scripts/dr.ps1 drill
```

Backs up the running stack, restores that backup over it and verifies. Rehearse it after any change to a database
schema or to what the gateway stores, and at least once a quarter on a copy of production.

Last rehearsal: see [docs/perf/README.md](../perf/README.md#p37-ha-and-the-slos), section "Disaster recovery drill".

## Rotate keys

| Key | How it rotates | What keeps working |
|---|---|---|
| STS token signing (`sts-keys`) | On its own, also while running: when the newest key is older than `Sts:KeyRotationDays` (30), one replica makes a new one, which signs 10 minutes later. The JWKS publishes the newest three. **To rotate now** (a key may be exposed): delete that key's `key-<kid>.pem`; every replica drops it within 30 s and signs with the next one (a new one if none is left). Restart the STS replicas to make it immediate. | Old tokens, after a scheduled rotation (they live 10 minutes). After an emergency rotation, tokens signed with the deleted key stop verifying; agents get new ones. |
| Approval grant signing (`approval-keys`) | Only the newest `grant-key-*.pem` signs and is published. To rotate: stop the approval service, delete the key file, start it (it makes a new one). | Approvals not yet decided. Grants already issued with the old key no longer verify, so those approvals must be approved again. |
| Policy bundle signing | `policy keygen` makes a pair: put the private key in the CI secret `POLICY_SIGNING_KEY`, commit the public key and redeploy the PDPs with it, then publish a bundle signed with the new key. | A PDP keeps its last good bundle until one signed with the key it trusts arrives. |
| DPoP nonce key (MCP proxy) | Change `Gateway:Dpop:Nonce:Key` on every replica. | Clients holding a nonce from the old key get one `401 use_dpop_nonce` and retry with the new nonce (the SDK and the demo do this). |
| Database and Redis passwords | Set the new password, update the connection strings, restart the services one replica at a time. | The other replica, behind the load balancer. |

A signing key's name starts with the time it was made (`key-<yyyyMMddHHmmss>-…`), so the STS still knows its newest key
after a restore. Keys named without it, from earlier versions, go by the file's creation time: after a restore the STS
may sign with any of those; tokens still verify, because the JWKS publishes all of them (up to three). Run `scripts/demo.ps1` after a restore or a rotation to check tokens end to end.
