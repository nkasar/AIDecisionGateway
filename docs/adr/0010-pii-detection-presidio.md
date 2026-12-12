# 0010 — PII detection with Presidio, sensitive entities only

Status: Proposed · December 2026

## Context
Guardrails need to find PII in arguments (data leaving the company) and in results (data beyond the agent's clearance). Doc 07 proposed Microsoft Presidio. The P3.0 spike (`spikes/guardrails/README.md`) found all 19 expected entities in 30 texts, flagged one clean text, and answered in 16 ms (p99) for a short text and 32 ms for 700 characters.

## Decision
- Presidio's analyzer and anonymizer run as **two containers** in compose; the proxies and the PDP call them over HTTP.
- Each tool's manifest lists the entities to look for; the default set is `EMAIL_ADDRESS, PHONE_NUMBER, CREDIT_CARD, IBAN_CODE, US_SSN, IP_ADDRESS, PERSON`. `DATE_TIME`, `LOCATION` and `URL` are never on by default: they flagged 6 of 10 clean business texts.
- Threshold **0.4**: Presidio scores phone numbers 0.4 unless a context word is nearby.
- Masking uses the anonymizer's `<ENTITY>` replacement; results keep their shape.

## Consequences
- Two more containers (about 0.8 GB of memory for the analyzer).
- `PERSON` comes from a language model and will miss names in other languages and flag some product names; it is per tool and can be turned off.
- English only for now. Other languages need their spaCy models added to the image.
