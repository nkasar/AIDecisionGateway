# 0006 — One admin portal

Status: Accepted · December 2026

## Decision
`ui/registry-admin` grows into the gateway admin portal: Registry, Call approvals, Audit search and Kill switch. The user-facing Consent Center is a route in the same app. Realm roles decide what each person sees. The rename to `ui/admin-portal` happens when the second area lands.

## Consequences
- One sign-in (Keycloak client), one design, one build and CI job.
- The bundle grows. Split into lazy-loaded routes if it becomes a problem.
