package workerpool

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestAddReturnsTaskError(t *testing.T) {
	pool := New(t.Context(), 1)

	want := errors.New("boom")
	if err := pool.Execute(t.Context(), func() error { return want }); !errors.Is(err, want) {
		t.Fatalf("Add() error = %v, want %v", err, want)
	}
	if err := pool.Execute(t.Context(), func() error { return nil }); err != nil {
		t.Fatalf("Add() error = %v, want nil", err)
	}
}

func TestAddReturnsContextError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	pool := New(t.Context(), 1)
	if err := pool.Execute(ctx, func() error { return nil }); !errors.Is(err, context.Canceled) {
		t.Fatalf("Add() error = %v, want context.Canceled", err)
	}
}

func TestSubmitReturnsBeforeTaskFinishes(t *testing.T) {
	pool := New(t.Context(), 1)

	release := make(chan struct{})
	started := make(chan struct{})
	finished := make(chan struct{})

	if err := pool.Add(t.Context(), func() error {
		close(started)
		<-release
		close(finished)
		return nil
	}); err != nil {
		t.Fatalf("Submit() error = %v", err)
	}

	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("submitted task did not start")
	}

	select {
	case <-finished:
		t.Fatal("Submit() waited for the task to finish")
	default:
	}

	close(release)
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("submitted task did not finish")
	}
}

func TestSubmitReturnsContextError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	pool := New(t.Context(), 1)
	if err := pool.Add(ctx, func() error { return nil }); !errors.Is(err, context.Canceled) {
		t.Fatalf("Submit() error = %v, want context.Canceled", err)
	}
}
