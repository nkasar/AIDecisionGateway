# 0007 — CIBA through Keycloak with a mock authenticator

Status: Accepted · December 2026

## Decision
Users who aren't at the screen confirm tier-3 actions through Keycloak's CIBA support. Keycloak's authentication channel is a small **mock authenticator** service in compose, a page where the "phone" approves or denies. It stands in for a real authenticator app.

## Consequences
- The CIBA path runs offline and in CI.
- A real deployment replaces the mock with the organisation's authenticator; only the Keycloak authentication-channel setting changes.

## Built (December 2026)
- Keycloak 26 CIBA in poll mode; the authentication channel is `samples/DecisionGateway.Samples.MockAuthenticator` (http://localhost:5800), set with `KC_SPI_CIBA_AUTH_CHANNEL__CIBA_HTTP_AUTH_CHANNEL__HTTP_AUTHENTICATION_CHANNEL_URI`.
- The approval service starts requests with the `gateway-approvals` client and polls for the answer. A confirmation is a request of kind `Confirmation` that only the user answers; once confirmed, its grant (`kind: confirmation`) satisfies step-up for exactly that call, once.
- Keycloak's binding message is at most 50 characters without spaces, so the device shows `<tool>-<code>` (for example `payments.pay-7F3A`) rather than the call's arguments.
