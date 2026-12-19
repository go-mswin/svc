// Copyright (c) the go-mswin authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package svc

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime/debug"
	"sync"
	"syscall"
)

// ctrl is a control request from the Service Control Manager.
type ctrl int

const (
	ctrlStop ctrl = iota
	ctrlShutdown
	ctrlInterrogate
)

// Seams: the Windows build points them at the Service Control Manager.
var (
	isService      = platformIsService
	runService     = platformRun
	consoleContext = func() (context.Context, context.CancelFunc) {
		return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	}
)

// callHandler runs h and turns a panic into an error that carries the value
// and the goroutine stack at the point of the panic.
//
// The SCM sees a recovered panic as a stop, not as a crash, with exit code 1
// (0 after a requested stop): the recovery actions run for it only when
// Install set the non-crash flag (so never with Recovery.CrashOnly).
//
// The stack names the build machine's source paths (unless built with
// -trimpath) and prints argument words. If the caller logs the error from Run
// through EventLogHandler, all of it reaches the Application event log.
func callHandler(ctx context.Context, h Handler, ready func()) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("svc: handler panicked: %v\n%s", r, debug.Stack())
		}
	}()
	return h(ctx, ready)
}

// hasMulti reports whether a multi-error (an Unwrap() []error) occurs in the
// chain of err.
func hasMulti(err error) bool {
	for err != nil {
		switch e := err.(type) {
		case interface{ Unwrap() []error }:
			return true
		case interface{ Unwrap() error }:
			err = e.Unwrap()
		default:
			return false
		}
	}
	return false
}

// afterStop is the error Run returns once a stop was requested (Stop,
// Shutdown or Ctrl+C): nil when the handler returned nil or only reported the
// cancellation (errors.Is(err, context.Canceled), which a cancelled DialContext
// error satisfies through its Is method) with no multi-error in its chain.
// Everything else is returned as is: an error joined with Canceled, an error
// whose Unwrap yields nil, http.ErrServerClosed, a panic.
func afterStop(err error) error {
	if err == nil || (errors.Is(err, context.Canceled) && !hasMulti(err)) {
		return nil
	}
	return err
}

// exitCode is the exit status reported to the SCM when the service stops. A
// requested stop always reports (false, 0), whatever the handler returned, so
// that the recovery actions never restart a service an operator stopped; the
// error still comes back from Run. A handler that returns an error or panics
// on its own reports service-specific exit code 1.
func exitCode(stopped bool, err error) (specific bool, code uint32) {
	if err != nil && !stopped {
		return true, 1
	}
	return false, 0
}

// execute is the service state machine, free of any Windows type. It reports
// START_PENDING, runs the handler, reports RUNNING once the handler calls
// ready, answers interrogations, and on Stop, Shutdown or a closed request
// channel reports STOP_PENDING, cancels the context and waits for the handler.
// A handler that returns on its own ends the service with its error. stopped
// tells whether a stop was requested.
func execute(h Handler, reqs <-chan ctrl, report func(State)) (stopped bool, err error) {
	report(StartPending)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	readyCh := make(chan struct{})
	ready := sync.OnceFunc(func() { close(readyCh) })
	done := make(chan error, 1)
	go func() { done <- callHandler(ctx, h, ready) }()

	state := StartPending
	for {
		select {
		case <-readyCh:
			state = Running
			report(Running)
			readyCh = nil // a nil channel is never selected again
		case c, ok := <-reqs:
			if ok && c == ctrlInterrogate {
				report(state)
				continue
			}
			report(StopPending)
			cancel()
			return true, afterStop(<-done)
		case err := <-done:
			return false, err
		}
	}
}

// runConsole runs h in the foreground until it returns or Ctrl+C cancels it.
func runConsole(h Handler) error {
	ctx, cancel := consoleContext()
	defer cancel()
	err := callHandler(ctx, h, func() {})
	if ctx.Err() != nil {
		return afterStop(err)
	}
	return err
}
