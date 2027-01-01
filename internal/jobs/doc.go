// Package jobs is the L2 job domain: the job state machine, delivery-time
// re-evaluation, ack/events/result, chunked /content, live continuous jobs
// (<= 10 fps), exclusive locks with idle leases, approval hash binding, and
// idempotency keys. Enqueue is the only path that inserts a job.
//
// Dependencies: store, authz, snp (authz is an allow-listed same-layer
// import). Every job-table SQL statement lives in internal/store
// (jobs_repo.go) and runs on the single write connection through
// store.DomainTx; database/sql itself stays inside internal/store
// (scripts/check-arch.sh).
package jobs
