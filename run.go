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

// callHandler runs h and turns a panic into an error.
func callHandler(ctx context.Context, h Handler, ready func()) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("svc: handler panicked: %v", r)
		}
	}()
	return h(ctx, ready)
}

// execute is the service state machine, free of any Windows type. It reports
// START_PENDING, runs the handler, reports RUNNING once the handler calls
// ready, answers interrogations, and on Stop, Shutdown or a closed request
// channel reports STOP_PENDING, cancels the context and waits for the handler.
// A handler that returns on its own ends the service with its error.
func execute(h Handler, reqs <-chan ctrl, report func(State)) error {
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
			if err := <-done; !errors.Is(err, context.Canceled) {
				return err
			}
			return nil
		case err := <-done:
			return err
		}
	}
}

// runConsole runs h in the foreground until it returns or Ctrl+C cancels it.
func runConsole(h Handler) error {
	ctx, cancel := consoleContext()
	defer cancel()
	err := callHandler(ctx, h, func() {})
	if ctx.Err() != nil && errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}
