// Copyright (c) the go-mswin authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package svc

import (
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"time"
)

// right is the least access a management call needs on the service handle.
type right int

const (
	rightQuery     right = iota // query the status
	rightStart                  // start (and query)
	rightStop                   // stop (and query)
	rightUninstall              // delete, stop and query
)

// manager is the Service Control Manager; service is one service handle. The
// Windows build implements them over golang.org/x/sys/windows/svc/mgr; the
// tests implement them with fakes, which is how this package reaches full
// coverage without a Windows host.
type manager interface {
	// Create installs the service: executable, arguments, account, start
	// type, display name, description, delayed start and restricted SID.
	Create(s spec) (service, error)
	Open(name string, r right) (service, error)
	// RegisterEventSource and UnregisterEventSource manage the event-log
	// source of the same name.
	// RegisterEventSource reports created true when this call created the
	// source, false when it adopted an existing one identical to what it
	// would have written.
	RegisterEventSource(name string) (created bool, err error)
	UnregisterEventSource(name string) error
	Close() error
}

type service interface {
	Close() error
	Delete() error
	Start(args []string) error
	// Stop sends the stop control and returns the status it answered.
	Stop() (ServiceStatus, error)
	Query() (ServiceStatus, error)
	SetRequiredPrivileges(names []string) error
	SetRecovery(actions []RecoveryAction, reset time.Duration) error
	// SetRecoveryOnNonCrash sets SERVICE_FAILURE_ACTIONS_FLAG, so that the
	// actions also run when the service stops with a non-zero exit code.
	SetRecoveryOnNonCrash(on bool) error
	SetSecurity(sddl string) error
}

// Seams.
var (
	openManager  = openSCM // create is true for Install only
	sleep        = time.Sleep
	now          = time.Now
	pollInterval = 300 * time.Millisecond
)

const maxTimeout = time.Hour

// errCannotAcceptCtrl is ERROR_SERVICE_CANNOT_ACCEPT_CTRL (1061): per
// Microsoft's ControlService page, the SCM answers it to a control sent while
// the service is STOP_PENDING (or START_PENDING for the other controls).
var errCannotAcceptCtrl = errors.New("svc: the service cannot accept the control in its current state")

// mapCode maps a Windows error number to this package's errors; the number
// stays reachable through errors.Is/As on the wrapped error.
func mapCode(code uint32, err error) error {
	var target error
	switch code {
	case 5:
		target = ErrAccessDenied
	case 1060:
		target = ErrNotInstalled
	case 1061:
		target = errCannotAcceptCtrl
	case 1062:
		target = ErrNotRunning
	case 1073:
		target = ErrExists
	default:
		return err
	}
	return fmt.Errorf("%w: %w", target, err)
}

// Install installs the service described by c. It validates c first and
// refuses on any problem. A failure after creation deletes the service again.
//
// If an event source of the same name already exists and holds the values
// Install would write (same names, types and data as read, no other value, no
// subkey), Install adopts it: such a source is what an `sc.exe delete`, or an
// Uninstall that failed halfway, leaves behind. Only values are compared, not
// the key's security descriptor. A rollback removes the source only when this
// Install created it, never an adopted one; a later Uninstall does remove an
// adopted source, by name, like one Install created. Any difference makes
// Install fail and roll back, leaving that source untouched.
//
// The failure-actions flag it sets (so that a handler returning an error is
// restarted) takes effect at the next system start, per Microsoft: on a freshly
// installed service such a restart may not happen until Windows is rebooted.
func Install(c Config) error {
	s, err := c.resolve()
	if err != nil {
		return err
	}
	m, err := openManager(true)
	if err != nil {
		return err
	}
	defer m.Close()
	h, err := m.Create(s)
	if err != nil {
		return err
	}
	defer h.Close()

	type step struct {
		what string
		do   func() error
	}
	// registered is true only once this call created the event source, so a
	// rollback never removes a source that was already there (adopted).
	registered := false
	steps := []step{
		{"set recovery actions", func() error { return h.SetRecovery(s.Actions, s.ResetPeriod) }},
	}
	if hasRestart(s.Actions) && !s.CrashOnly {
		// Without the flag the SCM restarts only a process that dies without
		// reporting SERVICE_STOPPED; a handler error ends in SERVICE_STOPPED
		// with a non-zero exit code.
		steps = append(steps, step{"set failure actions on non-crash failures", func() error { return h.SetRecoveryOnNonCrash(true) }})
	}
	steps = append(steps,
		step{"set the service DACL", func() error { return h.SetSecurity(s.SDDL) }},
		step{"register the event source", func() error {
			created, err := m.RegisterEventSource(s.Name)
			registered = created
			return err
		}},
	)
	if len(s.Privileges) > 0 {
		steps = append(steps, step{"set required privileges", func() error { return h.SetRequiredPrivileges(s.Privileges) }})
	}
	for _, st := range steps {
		if err := st.do(); err != nil {
			errs := []error{fmt.Errorf("svc: %s of %s: %w", st.what, s.Name, err), h.Delete()}
			if registered {
				errs = append(errs, m.UnregisterEventSource(s.Name))
			}
			return errors.Join(errs...)
		}
	}
	return nil
}

// sourceState is the content of an event source's registry key, in a form
// free of Windows types: each value as "dword:N", "expand:TEXT" or "type:N"
// (any other registry type), by lower-cased name (registry names ignore case),
// and the names of its subkeys.
type sourceState struct {
	values  map[string]string
	subkeys []string
}

// sourceTypes is EVENTLOG_ERROR_TYPE|EVENTLOG_WARNING_TYPE|EVENTLOG_INFORMATION_TYPE
// (checked against x/sys in the Windows tests).
const sourceTypes = 7

// sourceMsgFile is the EventMessageFile every source of this package points to.
const sourceMsgFile = `%SystemRoot%\System32\EventCreate.exe`

// wantSource is what registering a source writes (the values
// eventlog.InstallAsEventCreate writes).
func wantSource() sourceState {
	return sourceState{values: map[string]string{
		"customsource":     "dword:1",
		"eventmessagefile": "expand:" + sourceMsgFile,
		"typessupported":   fmt.Sprintf("dword:%d", sourceTypes),
	}}
}

// diffSource describes how got differs from want, or returns "" when equal.
func diffSource(want, got sourceState) string {
	var d []string
	for _, n := range sortedKeys(want.values) {
		if g, ok := got.values[n]; !ok {
			d = append(d, "missing value "+n)
		} else if g != want.values[n] {
			d = append(d, fmt.Sprintf("value %s is %q, want %q", n, g, want.values[n]))
		}
	}
	for _, n := range sortedKeys(got.values) {
		if _, ok := want.values[n]; !ok {
			d = append(d, "extra value "+n)
		}
	}
	if len(got.subkeys) > 0 {
		d = append(d, fmt.Sprintf("has %d subkey(s)", len(got.subkeys)))
	}
	return strings.Join(d, "; ")
}

func sortedKeys(m map[string]string) []string {
	k := make([]string, 0, len(m))
	for n := range m {
		k = append(k, n)
	}
	sort.Strings(k)
	return k
}

// registerSource registers an event source: create its registry key
// (reporting whether it already existed), then write its values, and, if that
// fails, remove the key. A key this call created is removed again when a value
// write fails, so no orphan stays behind.
//
// A key that already existed is never written to nor removed. If read shows it
// holds what write would have written (as sourceState sees it), it is adopted (created false,
// no error: it is what an interrupted uninstall leaves); otherwise the call
// fails and names the differences.
//
// Known residual window: if a value write fails and, in that instant, another
// administrator process deletes and recreates the key or adds values to it, the
// rollback removes the key by name, including what that process wrote. Two rare
// events at once; not guarded.
func registerSource(name string, create func() (existed bool, err error), read func() (sourceState, error), write, remove func() error) (created bool, err error) {
	existed, err := create()
	if err != nil {
		return false, err
	}
	if existed {
		got, err := read()
		if err != nil {
			return false, fmt.Errorf("svc: event source %q already registered and unreadable: %w", name, err)
		}
		if d := diffSource(wantSource(), got); d != "" {
			return false, fmt.Errorf("svc: event source %q already registered and differs from what svc writes (%s); left untouched", name, d)
		}
		return false, nil
	}
	if err := write(); err != nil {
		return false, errors.Join(err, remove())
	}
	return true, nil
}

func hasRestart(actions []RecoveryAction) bool {
	for _, a := range actions {
		if a.Type == ActionRestart {
			return true
		}
	}
	return false
}

// stopAndWait stops h and polls every pollInterval until it is stopped.
//
// A service already in STOP_PENDING refuses the stop control with
// ERROR_SERVICE_CANNOT_ACCEPT_CTRL (Microsoft, ControlService); it is then
// waited for like one that was just asked to stop. In any other state that
// error is returned as is.
func stopAndWait(h service, timeout time.Duration) error {
	deadline := now().Add(timeout)
	st, err := h.Stop()
	if errors.Is(err, errCannotAcceptCtrl) {
		q, qerr := h.Query()
		if qerr != nil {
			return qerr
		}
		if q.State != StopPending && q.State != Stopped {
			return err
		}
		st, err = q, nil
	}
	if err != nil {
		return err
	}
	for st.State != Stopped {
		if !now().Before(deadline) {
			// The stop control itself may have blocked past the deadline (the SCM
			// can hold ControlService for 30 s): look once more before giving up.
			if st, err = h.Query(); err != nil {
				return err
			}
			if st.State == Stopped {
				return nil
			}
			return fmt.Errorf("%w: service still %s after %v", ErrTimeout, st.State, timeout)
		}
		sleep(pollInterval)
		if st, err = h.Query(); err != nil {
			return err
		}
	}
	return nil
}

func checkTimeout(timeout time.Duration) error {
	if timeout <= 0 || timeout > maxTimeout {
		return invalidf("timeout must be between 0 (exclusive) and %v", maxTimeout)
	}
	return nil
}

func open(name string, r right) (service, func(), error) {
	if err := ValidateName(name); err != nil {
		return nil, nil, err
	}
	m, err := openManager(false)
	if err != nil {
		return nil, nil, err
	}
	h, err := m.Open(name, r)
	if err != nil {
		m.Close()
		return nil, nil, err
	}
	return h, func() { h.Close(); m.Close() }, nil
}

// Uninstall stops the service, waiting up to timeout for it to stop (a
// service that is not running is fine), deletes it and removes its event
// source, including one that Install adopted rather than created (the values
// cannot tell the two apart). A service already marked for deletion is
// reported by the SCM.
func Uninstall(name string, timeout time.Duration) error {
	if err := checkTimeout(timeout); err != nil {
		return err
	}
	if err := ValidateName(name); err != nil {
		return err
	}
	m, err := openManager(false)
	if err != nil {
		return err
	}
	defer m.Close()
	h, err := m.Open(name, rightUninstall)
	if err != nil {
		return err
	}
	defer h.Close()
	if err := stopAndWait(h, timeout); err != nil && !errors.Is(err, ErrNotRunning) {
		return err
	}
	if err := h.Delete(); err != nil {
		return err
	}
	if err := m.UnregisterEventSource(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("svc: service %s deleted, but its event source could not be removed: %w", name, err)
	}
	return nil
}

// Start starts the service, passing args to its ServiceMain.
func Start(name string, args ...string) error {
	if err := ValidateArgs(args); err != nil {
		return err
	}
	h, closeAll, err := open(name, rightStart)
	if err != nil {
		return err
	}
	defer closeAll()
	return h.Start(args)
}

// Stop asks the service to stop and waits up to timeout for it to be stopped.
// It returns ErrNotRunning if it was not running.
func Stop(name string, timeout time.Duration) error {
	if err := checkTimeout(timeout); err != nil {
		return err
	}
	h, closeAll, err := open(name, rightStop)
	if err != nil {
		return err
	}
	defer closeAll()
	return stopAndWait(h, timeout)
}

// Status returns the current status of the service.
func Status(name string) (ServiceStatus, error) {
	h, closeAll, err := open(name, rightQuery)
	if err != nil {
		return ServiceStatus{}, err
	}
	defer closeAll()
	return h.Query()
}
