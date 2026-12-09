# 0007 — CIBA through Keycloak with a mock authenticator

Status: Accepted · December 2026

## Decision
Users who aren't at the screen confirm tier-3 actions through Keycloak's CIBA support. Keycloak's authentication channel is a small **mock authenticator** service in compose, a page where the "phone" approves or denies. It stands in for a real authenticator app.

## Consequences
- The CIBA path runs offline and in CI.
- A real deployment replaces the mock with the organisation's authenticator; only the Keycloak authentication-channel setting changes.
