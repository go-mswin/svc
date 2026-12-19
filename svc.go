// Copyright (c) the go-mswin authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

// Package svc writes and manages Windows services.
//
// A service is one function, a [Handler]; [Run] hands it to the Service
// Control Manager when the process was started by it, and runs it in the
// foreground (stopped by Ctrl+C) otherwise. [Install], [Uninstall], [Start],
// [Stop] and [Status] manage the service from the outside. Every input is
// validated and refused, never repaired.
//
// The management functions return [ErrUnsupported] off Windows. Run works
// everywhere, in console mode, so a service can be developed on any system.
//
// Nothing in this package has yet run on a real Windows host beyond the
// checks of the CI Windows lane: see the README.
package svc

import (
	"context"
	"errors"
	"time"
)

// Handler is the body of a service. It is called once. ctx is cancelled when
// the Service Control Manager asks the service to stop or the system to shut
// down (or, in console mode, on Ctrl+C); the handler must then return. ready
// reports SERVICE_RUNNING and may be called any number of times; a handler
// that never calls it leaves the service in START_PENDING. Call it promptly:
// no wait hint or checkpoint is sent, and the SCM refuses Stop before ready.
//
// After a requested stop (Stop, Shutdown, or Ctrl+C in console mode) Run
// returns nil when the handler returns nil or an error that is
// [context.Canceled] (and no joined error is in its chain); any other result,
// including a panic recovered as an error, is returned by Run as is. In that
// case the SCM is still told exit code 0, so recovery actions never restart a
// service the operator stopped. A handler that returns an error or panics with
// no stop requested is reported to the SCM as a service-specific exit code 1.
// Whether the SCM then restarts it depends on the failure-actions flag, which
// Microsoft documents as taking effect at the next system start: on a freshly
// installed service the restart may not happen until Windows is rebooted
// (crashes are covered by the recovery actions themselves).
type Handler func(ctx context.Context, ready func()) error

// Errors returned by this package; match them with [errors.Is].
var (
	// ErrUnsupported is returned off Windows by everything that needs the
	// Service Control Manager.
	ErrUnsupported = errors.New("svc: Windows services are not supported on this platform")
	// ErrNotInstalled: no service of that name exists.
	ErrNotInstalled = errors.New("svc: service is not installed")
	// ErrExists: a service of that name is already installed.
	ErrExists = errors.New("svc: service already exists")
	// ErrNotRunning: the service is not running (a stop was refused for that).
	ErrNotRunning = errors.New("svc: service is not running")
	// ErrAccessDenied: the Service Control Manager refused; run elevated.
	ErrAccessDenied = errors.New("svc: access denied (run elevated)")
	// ErrTimeout: the service did not reach the awaited state in time.
	ErrTimeout = errors.New("svc: timed out waiting for the service")
	// ErrInvalid wraps every refusal of an invalid input.
	ErrInvalid = errors.New("svc: invalid input")
)

// State is the state of a service as reported to the SCM.
type State uint32

// The service states, with the values of SERVICE_STATUS.dwCurrentState.
const (
	Stopped         State = 1
	StartPending    State = 2
	StopPending     State = 3
	Running         State = 4
	ContinuePending State = 5
	PausePending    State = 6
	Paused          State = 7
)

var stateNames = map[State]string{
	Stopped: "stopped", StartPending: "start pending", StopPending: "stop pending",
	Running: "running", ContinuePending: "continue pending",
	PausePending: "pause pending", Paused: "paused",
}

// String names the state.
func (s State) String() string {
	if n, ok := stateNames[s]; ok {
		return n
	}
	return "unknown"
}

// ServiceStatus is a snapshot of a service, as returned by [Status].
type ServiceStatus struct {
	State                   State
	PID                     uint32
	Win32ExitCode           uint32
	ServiceSpecificExitCode uint32
}

// Account is the identity a service runs as.
type Account int

const (
	// AccountVirtual, the default, is the virtual account NT SERVICE\<Name>:
	// a per-service identity with no password to manage.
	AccountVirtual Account = iota
	// AccountLocalSystem runs as LocalSystem. It is never the default.
	AccountLocalSystem
	// AccountLocalService runs as NT AUTHORITY\LocalService.
	AccountLocalService
	// AccountNetworkService runs as NT AUTHORITY\NetworkService.
	AccountNetworkService
)

// StartType says when the service starts.
type StartType int

const (
	// StartAutomatic, the default, starts the service at boot.
	StartAutomatic StartType = iota
	// StartManual starts it on demand.
	StartManual
	// StartDisabled cannot be started.
	StartDisabled
)

// ActionType is a recovery action.
type ActionType int

const (
	// ActionRestart restarts the service after the delay.
	ActionRestart ActionType = iota
	// ActionNone does nothing.
	ActionNone
)

// RecoveryAction is one step of the failure policy: the Nth failure runs the
// Nth action, and the last one repeats.
type RecoveryAction struct {
	Type  ActionType
	Delay time.Duration
}

// Recovery is the failure policy. The zero value means the default: restart
// after 5 s, then after 30 s, then nothing, the failure count reset after 24 h.
type Recovery struct {
	Actions     []RecoveryAction
	ResetPeriod time.Duration // 0: 24 h
	Disabled    bool          // no recovery actions at all

	// CrashOnly restarts the service only when its process dies without
	// reporting SERVICE_STOPPED: Install then leaves the failure actions flag
	// (SERVICE_FAILURE_ACTIONS_FLAG, fFailureActionsOnNonCrashFailures) unset.
	// A handler that returns an error, or panics and is recovered, ends in
	// SERVICE_STOPPED with exit code 1 and is then never restarted. The zero
	// value sets the flag, which Microsoft documents as taking effect the next
	// time the system is started. Refused with ErrInvalid together with
	// Disabled, or when no action restarts the service.
	CrashOnly bool
}

// DefaultSDDL is the DACL Install applies to the service object when
// Config.SDDL is empty: Administrators and SYSTEM full control, nothing for
// anybody else. It is not the DACL the SCM gives a new service: Microsoft
// documents that one as letting LocalSystem, Administrators and Power Users
// start and stop (ControlService, Remarks).
//
// Reading, per Microsoft's SDDL documentation (Security Descriptor String
// Format, ACE Strings and SID Strings, learn.microsoft.com/windows/win32/secauthz):
// "D:" a DACL; "P" SE_DACL_PROTECTED, so no inheritance; each "(A;;GA;;;X)" an
// access-allowed ACE with GENERIC_ALL for X, where "BA" is the built-in
// administrators alias and "SY" is local system.
const DefaultSDDL = "D:P(A;;GA;;;BA)(A;;GA;;;SY)"

// Config describes a service to install.
type Config struct {
	Name        string // required: letters, digits, '.', '_' and '-'
	DisplayName string // default: Name
	Description string
	Exe         string   // required: absolute path of the executable
	Args        []string // command line of the service process

	Account            Account
	RequiredPrivileges []string // privilege names, e.g. "SeChangeNotifyPrivilege"
	RestrictedSID      bool     // SERVICE_SID_TYPE_RESTRICTED

	StartType        StartType
	DelayedAutoStart bool // only with StartAutomatic
	Recovery         Recovery

	// SDDL is the DACL of the service object (only a "D:" component is
	// accepted). Empty: DefaultSDDL.
	SDDL string
}

// IsService reports whether the process runs under the Service Control
// Manager, which is what Run uses to choose between the service dispatcher and
// console mode. On Windows it is golang.org/x/sys/windows/svc.IsWindowsService
// (the parent process has session ID zero and is called "services"); elsewhere
// it is false with a nil error, so Run always runs in console mode.
func IsService() (bool, error) { return isService() }

// Run runs the service name. Under the Service Control Manager it reports the
// state transitions and cancels the handler's context on Stop and Shutdown;
// otherwise (a console, a test) it runs the handler in the foreground with a
// context cancelled by Ctrl+C. It returns the handler's error, and nil when
// the handler returned because it was asked to stop.
func Run(name string, h Handler) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	if h == nil {
		return invalidf("handler is nil")
	}
	inService, err := isService()
	if err != nil {
		return err
	}
	if inService {
		return runService(name, h)
	}
	return runConsole(h)
}
