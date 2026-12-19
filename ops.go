// Copyright (c) the go-mswin authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package svc

import (
	"errors"
	"fmt"
	"io/fs"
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
	RegisterEventSource(name string) error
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

// mapCode maps a Windows error number to this package's errors; the number
// stays reachable through errors.Is/As on the wrapped error.
func mapCode(code uint32, err error) error {
	var target error
	switch code {
	case 5:
		target = ErrAccessDenied
	case 1060:
		target = ErrNotInstalled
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
// If an event source of the same name already exists, Install fails and rolls
// back, leaving that source intact.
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
	// registered is true only once this call registered the event source (the
	// registration refuses an existing source), so a rollback never removes a
	// source that was already there.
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
			if err := m.RegisterEventSource(s.Name); err != nil {
				return err
			}
			registered = true
			return nil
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

// registerSource registers an event source in three steps: create its registry
// key (reporting whether it already existed), write its values, and, if that
// fails, remove the key. A key that already existed is never written to nor
// removed: the call fails and leaves it intact. A key this call created is
// removed again when a value write fails, so no orphan stays behind.
//
// Known residual window: if a value write fails and, in that instant, another
// administrator process deletes and recreates the key or adds values to it, the
// rollback removes the key by name, including what that process wrote. Two rare
// events at once; not guarded.
func registerSource(name string, create func() (existed bool, err error), write, remove func() error) error {
	existed, err := create()
	if err != nil {
		return err
	}
	if existed {
		return fmt.Errorf("svc: event source %q already registered", name)
	}
	if err := write(); err != nil {
		return errors.Join(err, remove())
	}
	return nil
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
func stopAndWait(h service, timeout time.Duration) error {
	st, err := h.Stop()
	if err != nil {
		return err
	}
	deadline := now().Add(timeout)
	for st.State != Stopped {
		if !now().Before(deadline) {
			return ErrTimeout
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
// source. A service already marked for deletion is reported by the SCM.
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
