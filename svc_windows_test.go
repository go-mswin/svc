// Copyright (c) the go-mswin authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package svc

import (
	"context"
	"errors"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
)

// These tests run on the CI Windows lane. They touch the Service Control
// Manager read-only (a status query of a name that does not exist) and never
// install anything.

func TestWindowsSourceTypes(t *testing.T) {
	if eventlog.Error|eventlog.Warning|eventlog.Info != sourceTypes {
		t.Fatalf("sourceTypes %d, x/sys %d", sourceTypes, eventlog.Error|eventlog.Warning|eventlog.Info)
	}
}

// readSource reads a scratch key under HKCU (never the event log's) and agrees
// with wantSource about what a source holds.
func TestWindowsReadSource(t *testing.T) {
	path := `Software\go-mswin-svc-test-` + t.Name()
	k, _, err := registry.CreateKey(registry.CURRENT_USER, path, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	defer registry.DeleteKey(registry.CURRENT_USER, path)
	defer k.Close()
	if err := k.SetDWordValue("CustomSource", 1); err != nil {
		t.Fatal(err)
	}
	if err := k.SetExpandStringValue("EventMessageFile", sourceMsgFile); err != nil {
		t.Fatal(err)
	}
	if err := k.SetDWordValue("TypesSupported", sourceTypes); err != nil {
		t.Fatal(err)
	}
	got, err := readSource(k)
	if err != nil {
		t.Fatal(err)
	}
	if d := diffSource(wantSource(), got); d != "" {
		t.Errorf("read back differs: %s", d)
	}
	if err := k.SetStringValue("Extra", "x"); err != nil {
		t.Fatal(err)
	}
	if got, err = readSource(k); err != nil || diffSource(wantSource(), got) == "" {
		t.Errorf("an extra value went unseen: %v %+v", err, got)
	}
}

func TestWindowsIsServiceDoesNotFail(t *testing.T) {
	if _, err := platformIsService(); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsStatusOfMissingService(t *testing.T) {
	_, err := Status("svc-test-no-such-service")
	if !errors.Is(err, ErrNotInstalled) {
		t.Fatalf("got %v, want ErrNotInstalled", err)
	}
}

func TestWindowsSDDLSamplesParse(t *testing.T) {
	for _, s := range []string{DefaultSDDL, "D:(A;;GA;;;BA)", "D:PAI(A;CIOI;0x1F01FF;;;S-1-5-18)",
		"D:ARP(A;;GRGXGWSDWD;;;SY)(D;;WD;;;BU)(A;;CCLCSWRPDTLOCRRC;;;AU)"} {
		if _, err := windows.SecurityDescriptorFromString(s); err != nil {
			t.Errorf("%q accepted by ValidateSDDL but refused by Windows: %v", s, err)
		}
	}
}

func TestWindowsAdapter(t *testing.T) {
	run := func(h Handler, send ...svc.Cmd) (bool, uint32, []svc.Status) {
		r, s := make(chan svc.ChangeRequest, 8), make(chan svc.Status, 16)
		for _, c := range send {
			r <- svc.ChangeRequest{Cmd: c}
		}
		a := &adapter{h: h}
		exit, code := a.Execute(nil, r, s)
		close(s)
		var got []svc.Status
		for st := range s {
			got = append(got, st)
		}
		return exit, code, got
	}
	ok := func(ctx context.Context, ready func()) error {
		ready()
		<-ctx.Done()
		return ctx.Err()
	}
	exit, code, got := run(ok, svc.Pause, svc.Interrogate, svc.Stop)
	if exit || code != 0 {
		t.Errorf("clean stop: %v %d", exit, code)
	}
	if got[0].State != svc.StartPending || got[len(got)-1].State != svc.StopPending {
		t.Errorf("states %+v", got)
	}
	exit, code, _ = run(func(context.Context, func()) error { return errBoom })
	if !exit || code != 1 {
		t.Errorf("failure: %v %d", exit, code)
	}
	exit, _, _ = run(ok, svc.Shutdown)
	if exit {
		t.Error("shutdown must end cleanly")
	}
	// A handler error (or panic) after a requested stop is still reported as
	// exit code 0, so that recovery never restarts a service the operator
	// stopped; Run returns the error, not the SCM exit code.
	failing := func(ctx context.Context, ready func()) error {
		ready()
		<-ctx.Done()
		return errBoom
	}
	for _, c := range []svc.Cmd{svc.Stop, svc.Shutdown} {
		exit, code, _ = run(failing, c)
		if exit || code != 0 {
			t.Errorf("error after stop %v: %v %d", c, exit, code)
		}
	}
	exit, code, _ = run(func(ctx context.Context, ready func()) error {
		ready()
		<-ctx.Done()
		panic("boom")
	}, svc.Stop)
	if exit || code != 0 {
		t.Errorf("panic after stop: %v %d", exit, code)
	}
}
