// Copyright (c) the go-mswin authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package svc

import (
	"errors"
	"testing"
	"time"
)

var errBoom = errors.New("boom")

// fakeService records calls and injects errors.
type fakeService struct {
	calls   []string
	errs    map[string]error // by method name
	queries []ServiceStatus  // answers of successive Query calls; the last repeats
	stopSt  ServiceStatus
	privs   []string
	actions []RecoveryAction
	reset   time.Duration
	sddl    string
	args    []string

	nonCrash bool
	onStop   func() // runs inside Stop, before it answers
}

func (f *fakeService) rec(name string) error {
	f.calls = append(f.calls, name)
	return f.errs[name]
}

func (f *fakeService) Close() error  { return f.rec("Close") }
func (f *fakeService) Delete() error { return f.rec("Delete") }
func (f *fakeService) Start(a []string) error {
	f.args = a
	return f.rec("Start")
}
func (f *fakeService) Stop() (ServiceStatus, error) {
	if f.onStop != nil {
		f.onStop()
	}
	return f.stopSt, f.rec("Stop")
}
func (f *fakeService) Query() (ServiceStatus, error) {
	err := f.rec("Query")
	st := f.queries[0]
	if len(f.queries) > 1 {
		f.queries = f.queries[1:]
	}
	return st, err
}
func (f *fakeService) SetRequiredPrivileges(n []string) error {
	f.privs = n
	return f.rec("SetRequiredPrivileges")
}
func (f *fakeService) SetRecovery(a []RecoveryAction, r time.Duration) error {
	f.actions, f.reset = a, r
	return f.rec("SetRecovery")
}
func (f *fakeService) SetRecoveryOnNonCrash(on bool) error {
	f.nonCrash = on
	return f.rec("SetRecoveryOnNonCrash")
}
func (f *fakeService) SetSecurity(s string) error {
	f.sddl = s
	return f.rec("SetSecurity")
}

type fakeManager struct {
	svc       *fakeService
	errs      map[string]error
	calls     []string
	created   spec
	openRight right
	opened    string
	adopted   bool // RegisterEventSource adopts an existing source
}

func (m *fakeManager) rec(name string) error {
	m.calls = append(m.calls, name)
	return m.errs[name]
}

func (m *fakeManager) Create(s spec) (service, error) {
	m.created = s
	if err := m.rec("Create"); err != nil {
		return nil, err
	}
	return m.svc, nil
}

func (m *fakeManager) Open(name string, r right) (service, error) {
	m.opened, m.openRight = name, r
	if err := m.rec("Open"); err != nil {
		return nil, err
	}
	return m.svc, nil
}
func (m *fakeManager) RegisterEventSource(string) (bool, error) {
	err := m.rec("Register")
	return !m.adopted && err == nil, err
}
func (m *fakeManager) UnregisterEventSource(string) error { return m.rec("Unregister") }
func (m *fakeManager) Close() error                       { return m.rec("MgrClose") }

// install swaps the seams for fakes and a fake clock.
func install(t *testing.T) (*fakeManager, *fakeService) {
	t.Helper()
	fs := &fakeService{errs: map[string]error{}, queries: []ServiceStatus{{State: Stopped}}}
	fm := &fakeManager{svc: fs, errs: map[string]error{}}
	oldOpen, oldSleep, oldNow := openManager, sleep, now
	clock := time.Unix(0, 0)
	openManager = func(bool) (manager, error) {
		if err := fm.errs["openManager"]; err != nil {
			return nil, err
		}
		return fm, nil
	}
	polls := 0
	sleep = func(d time.Duration) {
		// A poll loop that lost its deadline must fail, not hang.
		if polls++; polls > 10000 {
			panic("svc test: poll loop has no deadline")
		}
		clock = clock.Add(d)
	}
	now = func() time.Time { return clock }
	t.Cleanup(func() { openManager, sleep, now = oldOpen, oldSleep, oldNow })
	return fm, fs
}
