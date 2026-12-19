// Copyright (c) the go-mswin authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package svc

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

// exe is execute without the stopped flag.
func exe(h Handler, reqs <-chan ctrl, report func(State)) error {
	_, err := execute(h, reqs, report)
	return err
}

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
			go func() { errc <- exe(waitHandler, reqs, rec.report) }()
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
	go func() { errc <- exe(h, reqs, rec.report) }()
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
	err := exe(func(context.Context, func()) error { return errBoom }, make(chan ctrl), rec.report)
	if !errors.Is(err, errBoom) {
		t.Errorf("got %v", err)
	}
	if err := exe(func(context.Context, func()) error { return nil }, make(chan ctrl), newRecorder().report); err != nil {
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
	go func() { errc <- exe(h, reqs, rec.report) }()
	<-rec.running
	reqs <- ctrlStop
	if err := <-errc; !errors.Is(err, errBoom) {
		t.Errorf("got %v", err)
	}
}

// nilUnwrap is a real error whose Unwrap yields nil; emptyMulti has an empty
// multi-error Unwrap. Neither is a cancellation.
type nilUnwrap struct{}

func (nilUnwrap) Error() string { return "database corrupt" }
func (nilUnwrap) Unwrap() error { return nil }

type emptyMulti struct{}

func (emptyMulti) Error() string   { return "empty multi" }
func (emptyMulti) Unwrap() []error { return nil }

// isCanceled matches through an Is method, as a cancelled DialContext error does.
type isCanceled struct{}

func (isCanceled) Error() string        { return "operation was canceled" }
func (isCanceled) Is(target error) bool { return target == context.Canceled }

// TestExitCodes is the whole table: what Run returns and what the SCM is told.
func TestExitCodes(t *testing.T) {
	panics := func(context.Context, func()) error { panic("oops") }
	for _, tc := range []struct {
		name     string
		stop     bool // a stop is requested before the handler returns
		ret      error
		panics   bool
		wantErr  func(error) bool
		specific bool
		code     uint32
	}{
		{name: "own nil", ret: nil, wantErr: isNil},
		{name: "own error", ret: errBoom, wantErr: is(errBoom), specific: true, code: 1},
		{name: "own panic", panics: true, wantErr: panicErr, specific: true, code: 1},
		{name: "own Canceled", ret: context.Canceled, wantErr: is(context.Canceled), specific: true, code: 1},
		{name: "stop nil", stop: true, wantErr: isNil},
		{name: "stop Canceled", stop: true, ret: context.Canceled, wantErr: isNil},
		{name: "stop wrapped Canceled", stop: true, ret: fmt.Errorf("w: %w", context.Canceled), wantErr: isNil},
		{name: "stop Is-Canceled", stop: true, ret: isCanceled{}, wantErr: isNil},
		{name: "stop joined Canceled+real", stop: true, ret: errors.Join(context.Canceled, errBoom), wantErr: is(errBoom)},
		{name: "stop joined Canceled only", stop: true, ret: errors.Join(context.Canceled), wantErr: is(context.Canceled)},
		{name: "stop wrapped joined", stop: true, ret: fmt.Errorf("w: %w", errors.Join(context.Canceled, errBoom)), wantErr: is(errBoom)},
		{name: "stop real", stop: true, ret: errBoom, wantErr: is(errBoom)},
		{name: "stop ErrServerClosed", stop: true, ret: http.ErrServerClosed, wantErr: is(http.ErrServerClosed)},
		{name: "stop nil-unwrap", stop: true, ret: nilUnwrap{}, wantErr: is(nilUnwrap{})},
		{name: "stop nil %w", stop: true, ret: fmt.Errorf("flush failed: %w", nil), wantErr: notNil},
		{name: "stop empty multi", stop: true, ret: emptyMulti{}, wantErr: is(emptyMulti{})},
		{name: "stop panic", stop: true, panics: true, wantErr: panicErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec, reqs := newRecorder(), make(chan ctrl)
			h := func(ctx context.Context, ready func()) error {
				if tc.panics {
					if tc.stop {
						ready()
						<-ctx.Done()
					}
					return panics(ctx, ready)
				}
				if tc.stop {
					ready()
					<-ctx.Done()
				}
				return tc.ret
			}
			type result struct {
				stopped bool
				err     error
			}
			res := make(chan result, 1)
			go func() {
				s, err := execute(h, reqs, rec.report)
				res <- result{s, err}
			}()
			if tc.stop {
				<-rec.running
				reqs <- ctrlStop
			}
			r := <-res
			if r.stopped != tc.stop || !tc.wantErr(r.err) {
				t.Errorf("stopped=%v err=%v", r.stopped, r.err)
			}
			specific, code := exitCode(r.stopped, r.err)
			if specific != tc.specific || code != tc.code {
				t.Errorf("exit (%v, %d), want (%v, %d)", specific, code, tc.specific, tc.code)
			}
		})
	}
}

func isNil(err error) bool  { return err == nil }
func notNil(err error) bool { return err != nil }
func is(target error) func(error) bool {
	return func(err error) bool { return errors.Is(err, target) }
}
func panicErr(err error) bool {
	return err != nil && strings.HasPrefix(err.Error(), "svc: handler panicked: oops\n") &&
		strings.Contains(err.Error(), "goroutine")
}

func TestHasMulti(t *testing.T) {
	if hasMulti(nil) || hasMulti(errBoom) || hasMulti(fmt.Errorf("%w", errBoom)) {
		t.Error("no multi-error here")
	}
	if !hasMulti(errors.Join(errBoom)) || !hasMulti(fmt.Errorf("%w", errors.Join(errBoom))) {
		t.Error("multi-error missed")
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

func TestIsServiceExported(t *testing.T) {
	withRunSeams(t)
	isService = func() (bool, error) { return true, errBoom }
	if ok, err := IsService(); !ok || !errors.Is(err, errBoom) {
		t.Errorf("got %v, %v", ok, err)
	}
	isService = func() (bool, error) { return false, nil }
	if ok, err := IsService(); ok || err != nil {
		t.Errorf("got %v, %v", ok, err)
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
	// Ctrl+C plus an error whose Unwrap hides nothing: returned as is.
	hn := func(ctx context.Context, ready func()) error {
		ready()
		cancel()
		<-ctx.Done()
		return nilUnwrap{}
	}
	if err := Run("demo", hn); err == nil {
		t.Error("nil-unwrap error swallowed after Ctrl+C")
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
