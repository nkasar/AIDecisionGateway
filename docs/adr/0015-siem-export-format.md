# 0015 — SIEM export: signed JSON batches over a webhook

Status: Proposed · December 2026

## Context
P3.6 exports audit, approval and registry events to a SIEM. Each SIEM has its own preferred intake (CEF over syslog, HTTP event collectors, JSON).

## Decision
The gateway sends **JSON batches over HTTPS** to a configured webhook. Each batch carries the tenant, a position range (first and last audit sequence numbers), the events, and an ES256 signature over the batch. The exporter resumes from the last acknowledged position after an outage. CEF is an optional formatter on the same pipeline.

## Consequences
- Every SIEM in use takes JSON over HTTP; no syslog infrastructure is needed.
- Gaps and tampering are detectable on the receiving side: positions are consecutive and batches are signed.
- At-least-once delivery: the receiver deduplicates by position.
