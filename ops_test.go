// Copyright (c) the go-mswin authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package svc

import (
	"errors"
	"io/fs"
	"reflect"
	"strings"
	"testing"
	"time"
)

func goodConfig() Config {
	return Config{Name: "demo", Exe: `C:\Program Files\demo\demo.exe`, Args: []string{"--service"}}
}

func TestInstallSuccess(t *testing.T) {
	fm, fs := install(t)
	c := goodConfig()
	c.RequiredPrivileges = []string{"SeChangeNotifyPrivilege"}
	if err := Install(c); err != nil {
		t.Fatal(err)
	}
	if fm.created.StartName != `NT SERVICE\demo` || fm.created.Exe != c.Exe {
		t.Errorf("created %+v", fm.created)
	}
	want := []string{"Create", "Register", "MgrClose"}
	if !reflect.DeepEqual(fm.calls, want) {
		t.Errorf("manager calls %v, want %v", fm.calls, want)
	}
	if fs.sddl != DefaultSDDL || fs.reset != 24*time.Hour || len(fs.actions) != 3 ||
		!reflect.DeepEqual(fs.privs, c.RequiredPrivileges) {
		t.Errorf("service %+v", fs)
	}
	if fs.calls[len(fs.calls)-1] != "Close" {
		t.Errorf("calls %v: handle not closed last", fs.calls)
	}
}

func TestInstallNoPrivileges(t *testing.T) {
	_, fs := install(t)
	if err := Install(goodConfig()); err != nil {
		t.Fatal(err)
	}
	if fs.privs != nil {
		t.Error("privileges set although none requested")
	}
}

func TestInstallRefusesInvalid(t *testing.T) {
	fm, _ := install(t)
	c := goodConfig()
	c.Exe = "relative.exe"
	if err := Install(c); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v", err)
	}
	if len(fm.calls) != 0 {
		t.Errorf("SCM touched: %v", fm.calls)
	}
}

func TestInstallManagerAndCreateErrors(t *testing.T) {
	fm, _ := install(t)
	fm.errs["openManager"] = errBoom
	if err := Install(goodConfig()); !errors.Is(err, errBoom) {
		t.Errorf("manager: %v", err)
	}
	delete(fm.errs, "openManager")
	fm.errs["Create"] = ErrExists
	if err := Install(goodConfig()); !errors.Is(err, ErrExists) {
		t.Errorf("create: %v", err)
	}
}

func TestInstallRollsBack(t *testing.T) {
	for _, failing := range []string{"SetRecovery", "SetSecurity", "SetRequiredPrivileges"} {
		t.Run(failing, func(t *testing.T) {
			fm, fs := install(t)
			fs.errs[failing] = errBoom
			c := goodConfig()
			c.RequiredPrivileges = []string{"SeBackupPrivilege"}
			if err := Install(c); !errors.Is(err, errBoom) {
				t.Fatalf("got %v", err)
			}
			if !contains(fs.calls, "Delete") {
				t.Errorf("not rolled back: %v", fs.calls)
			}
			_ = fm
		})
	}
	t.Run("Register", func(t *testing.T) {
		fm, fs := install(t)
		fm.errs["Register"] = errBoom
		fs.errs["Delete"] = ErrAccessDenied
		err := Install(goodConfig())
		if !errors.Is(err, errBoom) || !errors.Is(err, ErrAccessDenied) {
			t.Fatalf("got %v", err)
		}
		if contains(fm.calls, "Unregister") {
			t.Error("removed an event source this call did not register")
		}
	})
}

func TestInstallRollsBackEventSource(t *testing.T) {
	c := goodConfig()
	c.RequiredPrivileges = []string{"SeBackupPrivilege"}
	t.Run("after Register", func(t *testing.T) {
		fm, fs := install(t)
		fs.errs["SetRequiredPrivileges"] = errBoom
		fm.errs["Unregister"] = ErrAccessDenied
		err := Install(c)
		if !errors.Is(err, errBoom) || !errors.Is(err, ErrAccessDenied) {
			t.Fatalf("got %v", err)
		}
		if !contains(fm.calls, "Unregister") || !contains(fs.calls, "Delete") {
			t.Errorf("not rolled back: %v %v", fm.calls, fs.calls)
		}
	})
	for _, failing := range []string{"SetRecovery", "SetRecoveryOnNonCrash", "SetSecurity"} {
		t.Run("before Register/"+failing, func(t *testing.T) {
			fm, fs := install(t)
			fs.errs[failing] = errBoom
			if err := Install(c); !errors.Is(err, errBoom) {
				t.Fatalf("got %v", err)
			}
			if contains(fm.calls, "Unregister") {
				t.Errorf("event source removed though never registered: %v", fm.calls)
			}
			if !contains(fs.calls, "Delete") {
				t.Errorf("service not deleted: %v", fs.calls)
			}
		})
	}
}

func TestInstallSetsNonCrashFlag(t *testing.T) {
	_, fs := install(t)
	if err := Install(goodConfig()); err != nil {
		t.Fatal(err)
	}
	if !fs.nonCrash || !contains(fs.calls, "SetRecoveryOnNonCrash") {
		t.Errorf("flag not set: %v", fs.calls)
	}
	_, fs = install(t)
	c := goodConfig()
	c.Recovery = Recovery{Disabled: true}
	if err := Install(c); err != nil {
		t.Fatal(err)
	}
	if fs.nonCrash || contains(fs.calls, "SetRecoveryOnNonCrash") {
		t.Errorf("flag set without a restart action: %v", fs.calls)
	}
	_, fs = install(t)
	c.Recovery = Recovery{Actions: []RecoveryAction{{Type: ActionNone}}}
	if err := Install(c); err != nil {
		t.Fatal(err)
	}
	if contains(fs.calls, "SetRecoveryOnNonCrash") {
		t.Errorf("flag set without a restart action: %v", fs.calls)
	}
	_, fs = install(t)
	c = goodConfig()
	c.Recovery = Recovery{CrashOnly: true}
	if err := Install(c); err != nil {
		t.Fatal(err)
	}
	if fs.nonCrash || contains(fs.calls, "SetRecoveryOnNonCrash") {
		t.Errorf("flag set despite CrashOnly: %v", fs.calls)
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func TestUninstall(t *testing.T) {
	t.Run("running then stopped", func(t *testing.T) {
		fm, fs := install(t)
		fs.stopSt = ServiceStatus{State: StopPending}
		fs.queries = []ServiceStatus{{State: StopPending}, {State: Stopped}}
		if err := Uninstall("demo", 20*time.Second); err != nil {
			t.Fatal(err)
		}
		if fm.openRight != rightUninstall || !contains(fs.calls, "Delete") || !contains(fm.calls, "Unregister") {
			t.Errorf("%v %v", fm.calls, fs.calls)
		}
	})
	t.Run("not running is tolerated", func(t *testing.T) {
		_, fs := install(t)
		fs.errs["Stop"] = ErrNotRunning
		if err := Uninstall("demo", time.Second); err != nil {
			t.Fatal(err)
		}
		if !contains(fs.calls, "Delete") {
			t.Error("not deleted")
		}
	})
	t.Run("timeout", func(t *testing.T) {
		_, fs := install(t)
		fs.stopSt = ServiceStatus{State: StopPending}
		fs.queries = []ServiceStatus{{State: StopPending}}
		if err := Uninstall("demo", time.Second); !errors.Is(err, ErrTimeout) {
			t.Fatalf("got %v", err)
		}
		if contains(fs.calls, "Delete") {
			t.Error("deleted a service that did not stop")
		}
	})
	t.Run("query error", func(t *testing.T) {
		_, fs := install(t)
		fs.stopSt = ServiceStatus{State: StopPending}
		fs.errs["Query"] = errBoom
		if err := Uninstall("demo", time.Second); !errors.Is(err, errBoom) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("delete error", func(t *testing.T) {
		_, fs := install(t)
		fs.errs["Delete"] = errBoom
		if err := Uninstall("demo", time.Second); !errors.Is(err, errBoom) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("event source", func(t *testing.T) {
		fm, _ := install(t)
		fm.errs["Unregister"] = fs.ErrNotExist
		if err := Uninstall("demo", time.Second); err != nil {
			t.Fatalf("a missing source must be tolerated: %v", err)
		}
		fm.errs["Unregister"] = errBoom
		if err := Uninstall("demo", time.Second); !errors.Is(err, errBoom) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("refusals", func(t *testing.T) {
		fm, _ := install(t)
		if err := Uninstall("demo", 0); !errors.Is(err, ErrInvalid) {
			t.Errorf("timeout 0: %v", err)
		}
		if err := Uninstall("demo", 2*time.Hour); !errors.Is(err, ErrInvalid) {
			t.Errorf("timeout 2h: %v", err)
		}
		if err := Uninstall("de mo", time.Second); !errors.Is(err, ErrInvalid) {
			t.Errorf("name: %v", err)
		}
		fm.errs["openManager"] = errBoom
		if err := Uninstall("demo", time.Second); !errors.Is(err, errBoom) {
			t.Errorf("manager: %v", err)
		}
		delete(fm.errs, "openManager")
		fm.errs["Open"] = ErrNotInstalled
		if err := Uninstall("demo", time.Second); !errors.Is(err, ErrNotInstalled) {
			t.Errorf("open: %v", err)
		}
	})
}

func TestStartStopStatus(t *testing.T) {
	fm, fs := install(t)
	if err := Start("demo", "a", "b"); err != nil || !reflect.DeepEqual(fs.args, []string{"a", "b"}) || fm.openRight != rightStart {
		t.Fatalf("start: %v %v", err, fs.args)
	}
	fs.errs["Start"] = errBoom
	if err := Start("demo"); !errors.Is(err, errBoom) {
		t.Errorf("start error: %v", err)
	}
	if err := Start("demo", "a\x00"); !errors.Is(err, ErrInvalid) {
		t.Errorf("start args: %v", err)
	}
	if err := Start("", "a"); !errors.Is(err, ErrInvalid) {
		t.Errorf("start name: %v", err)
	}

	fs.stopSt = ServiceStatus{State: Stopped}
	if err := Stop("demo", time.Second); err != nil || fm.openRight != rightStop {
		t.Fatalf("stop: %v", err)
	}
	if err := Stop("demo", -1); !errors.Is(err, ErrInvalid) {
		t.Errorf("stop timeout: %v", err)
	}
	if err := Stop("../x", time.Second); !errors.Is(err, ErrInvalid) {
		t.Errorf("stop name: %v", err)
	}
	fs.errs["Stop"] = ErrNotRunning
	if err := Stop("demo", time.Second); !errors.Is(err, ErrNotRunning) {
		t.Errorf("stop not running: %v", err)
	}

	fs.queries = []ServiceStatus{{State: Running, PID: 42}}
	st, err := Status("demo")
	if err != nil || st.State != Running || st.PID != 42 || fm.openRight != rightQuery {
		t.Fatalf("status: %+v %v", st, err)
	}
	fm.errs["Open"] = ErrNotInstalled
	if _, err := Status("demo"); !errors.Is(err, ErrNotInstalled) {
		t.Errorf("status open: %v", err)
	}
	fm.errs["openManager"] = errBoom
	if _, err := Status("demo"); !errors.Is(err, errBoom) {
		t.Errorf("status manager: %v", err)
	}
}

func TestMapCode(t *testing.T) {
	base := errors.New("errno")
	for code, want := range map[uint32]error{5: ErrAccessDenied, 1060: ErrNotInstalled, 1062: ErrNotRunning, 1073: ErrExists} {
		got := mapCode(code, base)
		if !errors.Is(got, want) || !errors.Is(got, base) {
			t.Errorf("code %d: %v", code, got)
		}
	}
	if got := mapCode(1, base); got != base {
		t.Errorf("unmapped code changed the error: %v", got)
	}
}

// A key this call created is removed when a value write fails; a key that
// existed is never written to nor removed.
func TestRegisterSource(t *testing.T) {
	errCreate, errWrite, errRemove := errors.New("create"), errors.New("write"), errors.New("remove")
	run := func(existed bool, cErr, wErr, rErr error) (err error, calls []string) {
		err = registerSource("src1",
			func() (bool, error) { calls = append(calls, "create"); return existed, cErr },
			func() error { calls = append(calls, "write"); return wErr },
			func() error { calls = append(calls, "remove"); return rErr },
		)
		return err, calls
	}
	same := func(got, want []string) bool { return reflect.DeepEqual(got, want) }

	if err, c := run(false, nil, nil, nil); err != nil || !same(c, []string{"create", "write"}) {
		t.Errorf("success: %v %v", err, c)
	}
	// We created the key, a write failed: the key is removed, both errors kept.
	err, c := run(false, nil, errWrite, errRemove)
	if !errors.Is(err, errWrite) || !errors.Is(err, errRemove) || !same(c, []string{"create", "write", "remove"}) {
		t.Errorf("write failure: %v %v", err, c)
	}
	if err, c := run(false, nil, errWrite, nil); !errors.Is(err, errWrite) || !same(c, []string{"create", "write", "remove"}) {
		t.Errorf("write failure, clean remove: %v %v", err, c)
	}
	// The key existed: refused, neither written nor removed.
	if err, c := run(true, nil, nil, nil); err == nil || !strings.Contains(err.Error(), `"src1"`) || !same(c, []string{"create"}) {
		t.Errorf("existing key: %v %v", err, c)
	}
	// Creation failed: nothing to write or remove.
	if err, c := run(false, errCreate, nil, nil); !errors.Is(err, errCreate) || !same(c, []string{"create"}) {
		t.Errorf("create failure: %v %v", err, c)
	}
}

func TestStateString(t *testing.T) {
	if Running.String() != "running" || State(99).String() != "unknown" {
		t.Error("State.String")
	}
}
