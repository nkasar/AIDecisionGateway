# Runbook: alerts

Prometheus checks `deploy/alerts/rules.yml` every 10 s, and Alertmanager sends an email when an alert starts and when it
is over. **Critical**: calls are refused, or the audit is at risk; act now. **Warning**: everything still works, with
less in reserve; act the same day.

Start it with the overlay `docker-compose.alerts.yml` on top of the high-availability one. What fires now:
http://localhost:9490/alerts. Emails (development): http://localhost:8025. In the commands below, `dc` is
`docker compose` with the same `-f` files as at the start.

## Before real use

- `deploy/alerts/alertmanager.yml`: your mail server or paging service, and who is on duty.
- `deploy/alerts/rules.yml`, group `expected`: how many copies of each service you run. Change both together.
- Keep Prometheus and Alertmanager off public networks: they have no sign-in here.
- **Nothing here watches Prometheus itself.** Have a check outside this system ask `/-/healthy` on both.
- No alert covers old backups yet: backups are still started by hand (`disaster-recovery.md`).

## ServiceDown

Critical. No copy of a service has reported for 45 s: all are stopped or frozen. `dc ps -a <service>`, then
`dc logs --tail 100 <service>`. Restart it: `dc up -d <service>`; a frozen one: `dc restart <service>`.
What stops meanwhile: `sts` new tokens; `pdp` every decision; a proxy the calls through it; `approvals` calls that need
a person; `registry` changes only (services keep their last copy); `guardrails-ml` the calls whose content must be
checked; `siem-export` the export only.

## ReplicaMissing

Warning. One of two copies is gone and nobody notices yet; if the other one goes, it is `ServiceDown`. Same steps.
After a planned change of the number of copies: change the group `expected`.

## DependencyDown

Critical. Redis, PostgreSQL, OpenFGA, Keycloak or the load balancer (`lb`) hasn't answered for 30 s.

| Down | Meanwhile |
|---|---|
| `redis` | Tools of tier 2 and up are refused; used DPoP proofs are remembered per copy only |
| `postgres` | Tools of tier 2 and up are refused, and with OpenFGA's data in it calls whose relationship check isn't cached; other audit records wait in memory (`AuditRecordsWaiting`) |
| `openfga` | Calls whose relationship check isn't cached are refused |
| `keycloak` | Nobody can sign in; tokens already given out work until they expire |
| `lb` | Nothing reaches the services behind it |

`dc ps -a`, `dc logs`, then `dc restart <service>`. For PostgreSQL, look at the disk first (full?), and don't recreate its
volume. Lost data: `disaster-recovery.md`.

## ChecksFailing

Warning. The decision service answers that it couldn't do a check, 3 times or more in 5 minutes. The code says which:
`FGA.` OpenFGA, `KILLSWITCH.`, `BUDGET.`, `RUN.` and `CONSENT.` Redis, `AUDIT.` PostgreSQL, `APPROVAL.` and `STEPUP.` the approval service, `GUARDRAIL.` and
`OUTPUT.` the content checks (`guardrails-ml`, `presidio-analyzer`), `POLICY.` no policy bundle or a policy that fails, `ENGINE.TIMEOUT` something
answers too slowly, `ENGINE.STAGE_ERROR` a fault in the gateway: read the `pdp` log. These calls are refused or held, so
nothing unsafe runs. With `DependencyDown` at the same time, fix that one.

## GatewayUnavailable

Critical. A proxy refuses calls because it gets no decision or no token. Check `pdp`, `sts` and `lb`.

## DecisionsSlow

Warning. 1 in 100 decisions took over 1 s for 5 minutes (normal: about 10 ms; the limit is 9 s). Metric
`gateway.decision.stage.duration` shows which check. Most often it is the audit write waiting for a slow disk.

## AuditRecordsWaiting

Critical. Records of refused and low-risk calls are only in memory because PostgreSQL can't store them. **Don't stop or
restart `pdp`** before PostgreSQL is back: a copy that is killed loses them. They are written by themselves afterwards.

## AuditRecordsLost

Critical. The database refused a record for good, or too many were waiting. Each is in the `pdp` log as
"Audit record … was not stored", mostly with its content: save the log now (`dc logs --no-color pdp > pdp.log`).
The alert ends after an hour whether or not that was done.

## AuditChainBroken

Critical. A record was changed or deleted outside the gateway. Treat it as a security incident: change nothing in the
database, take a backup, and see the record's number in the `pdp` log ("The audit chain is broken") or
`GET /v1/audit/verify`. The SIEM has its own copy to compare with. The check runs 5 minutes after each start and then
once a day (`Gateway__Audit__ChainCheck__EveryHours`), so the alert stays until a check passes.

## AuditChainUnchecked

Warning. No check has finished for two days: the `pdp` log says why ("couldn't be checked").

## SiemExportFailing

Warning. The SIEM doesn't take the audit export. Nothing is lost: the export goes on where it stopped. Check the SIEM's
address and `dc logs siem-export`.
