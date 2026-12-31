package store

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestConcurrentWritesResolveBusyWithinTimeout(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	s1, err := Open(dir, Options{BusyTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("Open s1: %v", err)
	}
	defer s1.Close()
	if _, err := s1.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	// A second Store has its own write connection to the same file, so the
	// two writers really contend on the SQLite write lock.
	s2, err := Open(dir, Options{BusyTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("Open s2: %v", err)
	}
	defer s2.Close()

	// Part 1: s1 holds BEGIN IMMEDIATE; s2's write must wait on busy_timeout
	// and then succeed once s1 commits. SQLITE_BUSY is absorbed, not surfaced.
	locked := make(chan struct{})
	release := make(chan struct{})
	holderDone := make(chan error, 1)
	go func() {
		holderDone <- s1.WithImmediateTx(ctx, func(tx *Tx) error {
			close(locked)
			<-release
			_, err := tx.q.ExecContext(ctx, `INSERT INTO server_state (key, value, updated_at) VALUES ('holder','1',1)`)
			return err
		})
	}()
	<-locked

	start := time.Now()
	waiterDone := make(chan error, 1)
	go func() {
		waiterDone <- s2.WithImmediateTx(ctx, func(tx *Tx) error {
			_, err := tx.q.ExecContext(ctx, `INSERT INTO server_state (key, value, updated_at) VALUES ('waiter','1',1)`)
			return err
		})
	}()

	select {
	case err := <-waiterDone:
		t.Fatalf("waiter finished while the write lock was still held: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	close(release)
	if err := <-holderDone; err != nil {
		t.Fatalf("holder failed: %v", err)
	}
	select {
	case err := <-waiterDone:
		if err != nil {
			t.Fatalf("waiter failed after the lock was released: %v (kind=%s)", err, KindOf(err))
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("waiter did not resolve within the busy timeout")
	}
	elapsed := time.Since(start)
	if elapsed < 150*time.Millisecond {
		t.Errorf("waiter returned before the lock could be released (elapsed %v)", elapsed)
	}
	if elapsed > 5*time.Second {
		t.Errorf("waiter took %v, longer than the busy timeout", elapsed)
	}

	// Part 2: many goroutines writing through both Store handles, each with
	// its own BEGIN IMMEDIATE transaction. Every write must succeed within the
	// busy timeout (no SQLITE_BUSY surfaced).
	const workers = 8
	const perWorker = 10
	var wg sync.WaitGroup
	errCh := make(chan error, workers*perWorker)
	stressStart := time.Now()
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			st := s1
			if w%2 == 1 {
				st = s2
			}
			for i := 0; i < perWorker; i++ {
				key := fmt.Sprintf("w%02d_%02d", w, i)
				err := st.WithImmediateTx(ctx, func(tx *Tx) error {
					_, err := tx.q.ExecContext(ctx,
						`INSERT INTO server_state (key, value, updated_at) VALUES (?, ?, ?)`, key, "v", 1)
					return err
				})
				if err != nil {
					errCh <- err
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Errorf("concurrent writer error: %v (kind=%s)", err, KindOf(err))
	}
	if d := time.Since(stressStart); d > 5*time.Second {
		t.Errorf("concurrent writes took %v, longer than the busy timeout", d)
	}
	var count int
	if err := s1.read.QueryRowContext(ctx, `SELECT COUNT(*) FROM server_state WHERE key GLOB 'w[0-9][0-9]_[0-9][0-9]'`).Scan(&count); err != nil {
		t.Fatalf("count rows: %v", err)
	}
	if count != workers*perWorker {
		t.Errorf("committed rows = %d, want %d", count, workers*perWorker)
	}
}

func TestBusyTimeoutExceededIsTypedBusyError(t *testing.T) {
	dir := t.TempDir()
	ctx := context.Background()
	s1, err := Open(dir, Options{BusyTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("Open s1: %v", err)
	}
	defer s1.Close()
	if _, err := s1.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	s2, err := Open(dir, Options{BusyTimeout: 100 * time.Millisecond})
	if err != nil {
		t.Fatalf("Open s2: %v", err)
	}
	defer s2.Close()

	locked := make(chan struct{})
	release := make(chan struct{})
	holderDone := make(chan error, 1)
	go func() {
		holderDone <- s1.WithImmediateTx(ctx, func(tx *Tx) error {
			close(locked)
			<-release
			return nil
		})
	}()
	<-locked
	err = s2.WithImmediateTx(ctx, func(tx *Tx) error { return nil })
	close(release)
	if herr := <-holderDone; herr != nil {
		t.Fatalf("holder failed: %v", herr)
	}
	if !IsKind(err, KindBusy) {
		t.Fatalf("write while lock held past busy_timeout error = %v (kind=%s), want KindBusy", err, KindOf(err))
	}
}
