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
	for code, want := range map[uint32]error{5: ErrAccessDenied, 1060: ErrNotInstalled, 1061: errCannotAcceptCtrl, 1062: ErrNotRunning, 1073: ErrExists} {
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
	same := func(got, want []string) bool { return reflect.DeepEqual(got, want) }
	runWith := func(existed bool, got sourceState, readErr, cErr, wErr, rErr error) (created bool, err error, calls []string) {
		created, err = registerSource("src1",
			func() (bool, error) { calls = append(calls, "create"); return existed, cErr },
			func() (sourceState, error) { calls = append(calls, "read"); return got, readErr },
			func() error { calls = append(calls, "write"); return wErr },
			func() error { calls = append(calls, "remove"); return rErr },
		)
		return created, err, calls
	}
	run := func(existed bool, cErr, wErr, rErr error) (err error, calls []string) {
		_, err, calls = runWith(existed, wantSource(), nil, cErr, wErr, rErr)
		return err, calls
	}

	if created, err, c := runWith(false, sourceState{}, nil, nil, nil, nil); !created || err != nil || !same(c, []string{"create", "write"}) {
		t.Errorf("created: %v %v %v", created, err, c)
	}
	// An identical existing key is adopted: not written, not removed.
	if created, err, c := runWith(true, wantSource(), nil, nil, nil, nil); created || err != nil || !same(c, []string{"create", "read"}) {
		t.Errorf("adopted: %v %v %v", created, err, c)
	}
	// Value names ignore case (the reader lower-cases them; so does wantSource).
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
	// The key existed and differs: refused, neither written nor removed.
	diff := wantSource()
	diff.values["extra"] = "dword:1"
	if created, err, c := runWith(true, diff, nil, nil, nil, nil); created || err == nil ||
		!strings.Contains(err.Error(), `"src1"`) || !strings.Contains(err.Error(), "extra value extra") ||
		!strings.Contains(err.Error(), "left untouched") || !same(c, []string{"create", "read"}) {
		t.Errorf("differing key: %v %v %v", created, err, c)
	}
	// The key existed and cannot be read: refused, untouched.
	if created, err, c := runWith(true, sourceState{}, errWrite, nil, nil, nil); created || !errors.Is(err, errWrite) || !same(c, []string{"create", "read"}) {
		t.Errorf("unreadable key: %v %v %v", created, err, c)
	}
	// Creation failed: nothing to write or remove.
	if err, c := run(false, errCreate, nil, nil); !errors.Is(err, errCreate) || !same(c, []string{"create"}) {
		t.Errorf("create failure: %v %v", err, c)
	}
}

func TestDiffSource(t *testing.T) {
	if d := diffSource(wantSource(), wantSource()); d != "" {
		t.Fatalf("identical: %q", d)
	}
	mod := func(f func(s *sourceState)) string {
		s := wantSource()
		f(&s)
		return diffSource(wantSource(), s)
	}
	for name, tc := range map[string]struct {
		f    func(s *sourceState)
		want string
	}{
		"missing": {func(s *sourceState) { delete(s.values, "customsource") }, "missing value customsource"},
		"extra":   {func(s *sourceState) { s.values["categorymessagefile"] = "expand:x" }, "extra value categorymessagefile"},
		"default": {func(s *sourceState) { s.values[""] = "type:1" }, "extra value "},
		"data":    {func(s *sourceState) { s.values["typessupported"] = "dword:1" }, `value typessupported is "dword:1", want "dword:7"`},
		"kind":    {func(s *sourceState) { s.values["eventmessagefile"] = "type:1" }, "value eventmessagefile"},
		"subkey":  {func(s *sourceState) { s.subkeys = []string{"x"} }, "has 1 subkey(s)"},
		"several (sorted)": {func(s *sourceState) {
			delete(s.values, "typessupported")
			delete(s.values, "customsource")
		}, "missing value customsource; missing value typessupported"},
	} {
		if d := mod(tc.f); !strings.Contains(d, tc.want) {
			t.Errorf("%s: %q does not contain %q", name, d, tc.want)
		}
	}
}

func TestInstallAdoptedSourceSurvivesRollback(t *testing.T) {
	fm, fs := install(t)
	fm.adopted = true
	fs.errs["SetRequiredPrivileges"] = errBoom
	c := goodConfig()
	c.RequiredPrivileges = []string{"SeBackupPrivilege"}
	if err := Install(c); !errors.Is(err, errBoom) {
		t.Fatalf("got %v", err)
	}
	if contains(fm.calls, "Unregister") {
		t.Errorf("removed an adopted event source: %v", fm.calls)
	}
	if !contains(fs.calls, "Delete") {
		t.Errorf("service not deleted: %v", fs.calls)
	}
}

// A Stop call that blocks past the deadline (the SCM can hold ControlService
// for 30 s) must not turn an already stopped service into a timeout.
func TestUninstallStopBlocksPastDeadline(t *testing.T) {
	for name, tc := range map[string]struct {
		q    ServiceStatus
		qErr error
		want error
	}{
		"stopped":      {ServiceStatus{State: Stopped}, nil, nil},
		"still":        {ServiceStatus{State: StopPending}, nil, ErrTimeout},
		"query errors": {ServiceStatus{State: Stopped}, errBoom, errBoom},
	} {
		t.Run(name, func(t *testing.T) {
			_, fs := install(t)
			base := now
			var skew time.Duration
			now = func() time.Time { return base().Add(skew) }
			fs.onStop = func() { skew = time.Minute }
			fs.stopSt = ServiceStatus{State: StopPending}
			fs.queries = []ServiceStatus{tc.q}
			if tc.qErr != nil {
				fs.errs["Query"] = tc.qErr
			}
			err := Uninstall("demo", time.Second)
			if tc.want == nil {
				if err != nil || !contains(fs.calls, "Delete") {
					t.Fatalf("%v %v", err, fs.calls)
				}
				return
			}
			if !errors.Is(err, tc.want) || contains(fs.calls, "Delete") {
				t.Fatalf("%v %v", err, fs.calls)
			}
		})
	}
}

func TestUninstallStopPending(t *testing.T) {
	cannot := mapCode(1061, errors.New("errno 1061"))
	for name, tc := range map[string]struct {
		queries []ServiceStatus
		qErr    error
		want    error // nil: deleted
	}{
		"stop pending then stopped": {[]ServiceStatus{{State: StopPending}, {State: Stopped}}, nil, nil},
		"already stopped":           {[]ServiceStatus{{State: Stopped}}, nil, nil},
		"never stops":               {[]ServiceStatus{{State: StopPending}}, nil, ErrTimeout},
		"query error":               {[]ServiceStatus{{State: Stopped}}, errBoom, errBoom},
		"running":                   {[]ServiceStatus{{State: Running}}, nil, errCannotAcceptCtrl},
	} {
		t.Run(name, func(t *testing.T) {
			_, fs := install(t)
			fs.errs["Stop"] = cannot
			fs.queries = tc.queries
			if tc.qErr != nil {
				fs.errs["Query"] = tc.qErr
			}
			err := Uninstall("demo", time.Second)
			if tc.want == nil {
				if err != nil || !contains(fs.calls, "Delete") {
					t.Fatalf("%v %v", err, fs.calls)
				}
				return
			}
			if !errors.Is(err, tc.want) || contains(fs.calls, "Delete") {
				t.Fatalf("%v %v", err, fs.calls)
			}
			if tc.want == ErrTimeout && !strings.Contains(err.Error(), "stop pending") {
				t.Errorf("timeout error lacks the state: %v", err)
			}
		})
	}
}

func TestStateString(t *testing.T) {
	if Running.String() != "running" || State(99).String() != "unknown" {
		t.Error("State.String")
	}
}
