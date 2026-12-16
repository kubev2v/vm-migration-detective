package persistent

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A waiter must be able to abandon a shared inspection. The leader is not
// cancelled with it, so the remaining waiters still get its result.
func TestInflightTracker_CancelledWaiterDoesNotBlock(t *testing.T) {
	tracker := newInflightTracker[string]()
	key := CacheKey{VMMoref: "vm-1", SnapshotMoref: "snapshot-1"}

	release := make(chan struct{})
	leaderDone := make(chan struct{})
	leaderStarted := make(chan struct{})

	go func() {
		defer close(leaderDone)
		val, err, isWaiter := tracker.do(context.Background(), key, func() (string, error) {
			close(leaderStarted)
			<-release
			return "inspected", nil
		})
		if val != "inspected" || err != nil || isWaiter {
			t.Errorf("leader got (%q, %v, %v)", val, err, isWaiter)
		}
	}()
	<-leaderStarted

	// A waiter that gives up returns promptly instead of blocking on the leader.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err, isWaiter := tracker.do(ctx, key, func() (string, error) {
		t.Error("waiter must not execute the function")
		return "", nil
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("expected the waiter's context error, got: %v", err)
	}
	if !isWaiter {
		t.Error("expected isWaiter to be true")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("waiter blocked for %s, expected it to give up promptly", elapsed)
	}

	// A patient waiter still gets the leader's result.
	patient := make(chan string)
	patientEntering := make(chan struct{})
	go func() {
		close(patientEntering)
		val, _, isWaiter := tracker.do(context.Background(), key, func() (string, error) {
			t.Error("second waiter must not execute the function")
			return "", nil
		})
		if !isWaiter {
			t.Error("second caller should have waited, not become the leader")
		}
		patient <- val
	}()

	// Give the patient waiter time to block on the leader before releasing it,
	// otherwise it finds an empty tracker and becomes the leader itself.
	<-patientEntering
	time.Sleep(100 * time.Millisecond)

	close(release)
	<-leaderDone

	select {
	case val := <-patient:
		if val != "inspected" {
			t.Errorf("waiter got %q, want %q", val, "inspected")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("waiter never received the leader's result")
	}
}
