# 0006 — One admin portal

Status: Accepted · December 2026

## Decision
`ui/registry-admin` grows into the gateway admin portal: Registry, Call approvals, Audit search and Kill switch. The user-facing Consent Center is a route in the same app. Realm roles decide what each person sees. The rename to `ui/admin-portal` happens when the second area lands.

## Consequences
- One sign-in (Keycloak client), one design, one build and CI job.
- The bundle grows. Split into lazy-loaded routes if it becomes a problem.

## Built (December 2026, P2.5)
- The portal has three groups: Approvals (call approvals), Operations (Audit, Kill switch) and Registry. A tab shows only when the person's roles allow it: the operations screens ask the decision service (`GET /v1/admin/me`) what the person may do.
- The operations screens call the decision service directly with the person's Keycloak token (audience `gateway-admin-api`, realm roles `audit.reader` and `gateway.operator`). Scripts keep the STS `gateway.admin` scope.
- The folder is still `ui/registry-admin` (image `registry-ui`): renaming it touches compose, CI and the docs and changes no behaviour, so it waits for the Consent Center, which adds the user-facing area.
