// Copyright (c) the go-mswin authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

//go:build !windows

package svc

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestUnsupportedOffWindows(t *testing.T) {
	if ok, err := platformIsService(); ok || err != nil {
		t.Errorf("platformIsService: %v %v", ok, err)
	}
	if err := platformRun("demo", waitHandler); !errors.Is(err, ErrUnsupported) {
		t.Errorf("platformRun: %v", err)
	}
	if m, err := openSCM(true); m != nil || !errors.Is(err, ErrUnsupported) {
		t.Errorf("openSCM: %v %v", m, err)
	}
	if _, err := openEventSink("demo"); !errors.Is(err, ErrUnsupported) {
		t.Errorf("openEventSink: %v", err)
	}
	if err := Install(goodConfig()); !errors.Is(err, ErrUnsupported) {
		t.Errorf("Install: %v", err)
	}
	if _, err := Status("demo"); !errors.Is(err, ErrUnsupported) {
		t.Errorf("Status: %v", err)
	}
	if err := Uninstall("demo", time.Second); !errors.Is(err, ErrUnsupported) {
		t.Errorf("Uninstall: %v", err)
	}
	if _, err := NewEventLogHandler("demo", nil); !errors.Is(err, ErrUnsupported) {
		t.Errorf("NewEventLogHandler: %v", err)
	}
}

func TestRunFallsBackToConsoleOffWindows(t *testing.T) {
	called := false
	err := Run("demo", func(ctx context.Context, ready func()) error {
		ready()
		called = true
		return nil
	})
	if err != nil || !called {
		t.Errorf("Run: %v called=%v", err, called)
	}
}
