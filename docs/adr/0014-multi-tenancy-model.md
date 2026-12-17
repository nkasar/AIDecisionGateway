# 0014 — Multi-tenancy: an OpenFGA store per tenant, tenant keys everywhere else

Status: Accepted · December 2026 (built in P3.9; "As built" notes where the build differs)

## Context
Doc 11 leaves open decision 7: a shared OpenFGA store with a tenant prefix on every object, or one store per tenant. Part of it exists: the principal reads the tenant from the token's `tid` claim (`default` when absent), audit records and approvals carry it, and the kill switch has a tenant scope. Everything else assumes one tenant: one Keycloak realm (`gateway`), one OpenFGA store (`FgaState.StoreId`), registry tables (agents, tools, versions, grants) without a tenant, one `decision_audit` hash chain across tenants, and Redis keys such as `rate:{tool}:{agent}:{subject}`. P3.9 builds tenancy last; this record fixes the design now so packages P3.1 to P3.8 add tenant keys as they go.

## Decision
- **Tenant source:** the token's `tid` claim only (from a Keycloak organisation, or the realm), never a header or the request body. The STS copies it into every gateway token, and the `default` fallback is removed once tenants exist: a token without `tid` is refused. As built: a person's `tid` is a Keycloak user attribute (one realm; organisations later), an agent's is its STS client's `Tenant`. A token without `tid` still means the default tenant (`contoso`), so a single-tenant deployment needs no change; the STS refuses a `tid` that is not a tenant name, and an agent acting for a user of another tenant. The enforcement points read `tid` before the token is checked, only to find the tenant's tools; the decision is made on the checked token.
- **OpenFGA:** one store per tenant, created with the tenant; the PDP picks the store from the token's tenant. The decision cache key already starts with the store id.
- **Registry and approvals:** one database, a tenant column on every table (approvals has one already), part of every unique key (agent and tool names are unique per tenant) and every query, enforced by an EF Core global query filter.
- **Audit:** one hash chain per tenant (`PrevHash` is per tenant), so a tenant's chain can be verified and exported on its own.
- **Redis:** the tenant is the first segment of every key (`{tenant}:rate:...`, `{tenant}:loop:...`, ledger keys from 0012). As built (P3.9): the default tenant keeps the keys it had before tenants, so an upgrade loses no rate counter, quota, error-storm pause or token revocation; every other tenant's keys start with `t:{tenant}:` (budget counters, risk counters and pauses, revocations), which no key of the default tenant does. A tenant can also have limits across all its agents (`Gateway:TenantLimits:{tenant}`: calls per minute, spend per day).
- **Keys:** shared STS and approval signing keys, with the tenant in the signed claims; per-tenant keys are Phase 4.
- **Admin roles:** an admin is scoped to their tenant; a separate platform-admin role manages tenants. As built: no new role yet; the deployment's own operators are the default tenant's people and the gateway's machine clients. They see every tenant's audit and switches and engage global and tenant switches; everyone else sees and operates only their tenant's, and another tenant's record is "not found".

## Consequences
- A bug in an OpenFGA query can't cross tenants: the stores are separate. That is where a mistake would cost most.
- Store-per-tenant means a model migration runs once per tenant. Accepted while tenants are few (internal GA).
- Every new table from P3.1 on gets a tenant column now, so P3.9 is mostly wiring the token claim and the filters.
- The security suite (P3.10) gets tenant-crossing cases: same agent names, a token from tenant A against tenant B's tools, an admin of A reading B's audit.
