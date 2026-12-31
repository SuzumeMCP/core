// Package jobs is the L2 job domain: the job state machine, delivery-time
// re-evaluation, ack/events/result, chunked /content, live continuous jobs
// (<= 10 fps), exclusive locks with idle leases, approval hash binding, and
// idempotency keys. Enqueue is the only path that inserts a job.
//
// Dependencies: store, authz, snp, events (authz and events are allow-listed
// same-layer imports).
// PR-01 registers the package layout only; the implementation lands in PR-12.
package jobs
