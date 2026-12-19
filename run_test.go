// Copyright (c) the go-mswin authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package svc

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
)

// recorder collects reported states; execute reports from one goroutine.
type recorder struct {
	states  []State
	running chan struct{}
}

func newRecorder() *recorder { return &recorder{running: make(chan struct{})} }

func (r *recorder) report(s State) {
	r.states = append(r.states, s)
	if s == Running && len(r.states) == 2 {
		close(r.running)
	}
}

func waitHandler(ctx context.Context, ready func()) error {
	ready()
	ready() // idempotent
	<-ctx.Done()
	return ctx.Err()
}

func TestExecuteStop(t *testing.T) {
	for name, send := range map[string]func(chan ctrl){
		"stop":     func(c chan ctrl) { c <- ctrlStop },
		"shutdown": func(c chan ctrl) { c <- ctrlShutdown },
		"closed":   func(c chan ctrl) { close(c) },
	} {
		t.Run(name, func(t *testing.T) {
			rec, reqs := newRecorder(), make(chan ctrl)
			errc := make(chan error, 1)
			go func() { errc <- execute(waitHandler, reqs, rec.report) }()
			<-rec.running
			reqs <- ctrlInterrogate
			send(reqs)
			if err := <-errc; err != nil {
				t.Fatal(err)
			}
			want := []State{StartPending, Running, Running, StopPending}
			if !reflect.DeepEqual(rec.states, want) {
				t.Errorf("states %v, want %v", rec.states, want)
			}
		})
	}
}

func TestExecuteInterrogateWhilePending(t *testing.T) {
	rec, reqs := newRecorder(), make(chan ctrl)
	release := make(chan struct{})
	h := func(ctx context.Context, ready func()) error {
		<-release
		return nil
	}
	errc := make(chan error, 1)
	go func() { errc <- execute(h, reqs, rec.report) }()
	reqs <- ctrlInterrogate
	close(release)
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rec.states[:2], []State{StartPending, StartPending}) {
		t.Errorf("states %v", rec.states)
	}
}

func TestExecuteHandlerEndsEarly(t *testing.T) {
	rec := newRecorder()
	err := execute(func(context.Context, func()) error { return errBoom }, make(chan ctrl), rec.report)
	if !errors.Is(err, errBoom) {
		t.Errorf("got %v", err)
	}
	if err := execute(func(context.Context, func()) error { return nil }, make(chan ctrl), newRecorder().report); err != nil {
		t.Errorf("clean early return: %v", err)
	}
}

func TestExecuteHandlerErrorOnStop(t *testing.T) {
	rec, reqs := newRecorder(), make(chan ctrl)
	h := func(ctx context.Context, ready func()) error {
		ready()
		<-ctx.Done()
		return errBoom
	}
	errc := make(chan error, 1)
	go func() { errc <- execute(h, reqs, rec.report) }()
	<-rec.running
	reqs <- ctrlStop
	if err := <-errc; !errors.Is(err, errBoom) {
		t.Errorf("got %v", err)
	}
}

func TestExecuteJoinedCancelIsNotHidden(t *testing.T) {
	rec, reqs := newRecorder(), make(chan ctrl)
	h := func(ctx context.Context, ready func()) error {
		ready()
		<-ctx.Done()
		return errors.Join(context.Canceled, errBoom)
	}
	errc := make(chan error, 1)
	go func() { errc <- execute(h, reqs, rec.report) }()
	<-rec.running
	reqs <- ctrlStop
	if err := <-errc; !errors.Is(err, errBoom) {
		t.Errorf("joined error hidden: %v", err)
	}
	// Wrapped and joined bare cancellations stay clean.
	rec, reqs = newRecorder(), make(chan ctrl)
	h = func(ctx context.Context, ready func()) error {
		ready()
		<-ctx.Done()
		return errors.Join(fmt.Errorf("w: %w", context.Canceled), context.Canceled)
	}
	go func() { errc <- execute(h, reqs, rec.report) }()
	<-rec.running
	reqs <- ctrlStop
	if err := <-errc; err != nil {
		t.Errorf("bare cancellations: %v", err)
	}
}

func TestOnlyCanceled(t *testing.T) {
	if !onlyCanceled(nil) || !onlyCanceled(context.Canceled) {
		t.Error("nil and Canceled are clean")
	}
	if onlyCanceled(errBoom) || onlyCanceled(errors.Join(context.Canceled, errBoom)) ||
		onlyCanceled(fmt.Errorf("%w", errBoom)) {
		t.Error("a real error must count")
	}
}

func TestExecutePanic(t *testing.T) {
	err := execute(func(context.Context, func()) error { panic("oops") }, make(chan ctrl), newRecorder().report)
	if err == nil || !errors.Is(err, err) || err.Error() != "svc: handler panicked: oops" {
		t.Errorf("got %v", err)
	}
}

func withRunSeams(t *testing.T) {
	t.Helper()
	a, b, c := isService, runService, consoleContext
	t.Cleanup(func() { isService, runService, consoleContext = a, b, c })
}

func TestRunRefuses(t *testing.T) {
	withRunSeams(t)
	// An immediate handler: were the name check gone, Run would return nil
	// (a failure) instead of blocking in console mode (a hang).
	refused(t, "name", Run("a b", func(context.Context, func()) error { return nil }))
	refused(t, "nil", Run("demo", nil))
	isService = func() (bool, error) { return false, errBoom }
	if err := Run("demo", func(context.Context, func()) error { return nil }); !errors.Is(err, errBoom) {
		t.Errorf("got %v", err)
	}
}

func TestRunUnderSCM(t *testing.T) {
	withRunSeams(t)
	isService = func() (bool, error) { return true, nil }
	var gotName string
	runService = func(name string, h Handler) error { gotName = name; return errBoom }
	// Immediate handler: were the SCM branch skipped, console mode would
	// return nil here (a failure) rather than block (a hang).
	if err := Run("demo", func(context.Context, func()) error { return nil }); !errors.Is(err, errBoom) || gotName != "demo" {
		t.Errorf("got %v, %q", err, gotName)
	}
}

func TestRunConsole(t *testing.T) {
	withRunSeams(t)
	isService = func() (bool, error) { return false, nil }
	var cancel context.CancelFunc
	consoleContext = func() (context.Context, context.CancelFunc) {
		var ctx context.Context
		ctx, cancel = context.WithCancel(context.Background())
		return ctx, cancel
	}
	// Ctrl+C: the context is cancelled, the handler returns, Run is clean.
	h := func(ctx context.Context, ready func()) error {
		ready()
		cancel()
		<-ctx.Done()
		return ctx.Err()
	}
	if err := Run("demo", h); err != nil {
		t.Errorf("cancelled: %v", err)
	}
	// The handler's own error is returned.
	if err := Run("demo", func(context.Context, func()) error { return errBoom }); !errors.Is(err, errBoom) {
		t.Errorf("error: %v", err)
	}
	// Ctrl+C plus a real error: the real error is returned.
	hj := func(ctx context.Context, ready func()) error {
		ready()
		cancel()
		<-ctx.Done()
		return errors.Join(ctx.Err(), errBoom)
	}
	if err := Run("demo", hj); !errors.Is(err, errBoom) {
		t.Errorf("joined: %v", err)
	}
	// A Canceled error that Ctrl+C did not cause is not hidden.
	err := Run("demo", func(context.Context, func()) error { return context.Canceled })
	if !errors.Is(err, context.Canceled) {
		t.Errorf("spurious cancel: %v", err)
	}
}

func TestDefaultConsoleContext(t *testing.T) {
	ctx, cancel := consoleContext()
	if ctx.Err() != nil {
		t.Fatal("cancelled before use")
	}
	cancel()
	if ctx.Err() == nil {
		t.Error("cancel did not cancel")
	}
}
