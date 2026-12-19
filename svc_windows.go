// Copyright (c) the go-mswin authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

//go:build windows

package svc

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

// wrap maps a Windows error number to this package's errors.
func wrap(err error) error {
	var en syscall.Errno
	if errors.As(err, &en) {
		return mapCode(uint32(en), err)
	}
	return err
}

func platformIsService() (bool, error) { return svc.IsWindowsService() }

// adapter runs a Handler as an svc.Handler.
type adapter struct {
	h   Handler
	err error
}

func (a *adapter) Execute(_ []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	reqs := make(chan ctrl)
	quit := make(chan struct{})
	defer close(quit)
	go func() {
		defer close(reqs)
		for c := range r {
			var k ctrl
			switch c.Cmd {
			case svc.Stop:
				k = ctrlStop
			case svc.Shutdown:
				k = ctrlShutdown
			case svc.Interrogate:
				k = ctrlInterrogate
			default:
				continue
			}
			select {
			case reqs <- k:
			case <-quit:
				return
			}
		}
	}()
	report := func(st State) {
		var acc svc.Accepted
		if st == Running {
			acc = svc.AcceptStop | svc.AcceptShutdown
		}
		s <- svc.Status{State: svc.State(st), Accepts: acc}
	}
	stopped, err := execute(a.h, reqs, report)
	a.err = err
	return exitCode(stopped, err)
}

func platformRun(name string, h Handler) error {
	a := &adapter{h: h}
	if err := svc.Run(name, a); err != nil {
		return wrap(err)
	}
	return a.err
}

type winManager struct{ h windows.Handle }

func openSCM(create bool) (manager, error) {
	access := uint32(windows.SC_MANAGER_CONNECT)
	if create {
		access |= windows.SC_MANAGER_CREATE_SERVICE
	}
	h, err := windows.OpenSCManager(nil, nil, access)
	if err != nil {
		return nil, wrap(err)
	}
	return &winManager{h}, nil
}

func (m *winManager) Close() error { return windows.CloseServiceHandle(m.h) }

var accessMask = map[right]uint32{
	rightQuery:     windows.SERVICE_QUERY_STATUS,
	rightStart:     windows.SERVICE_START | windows.SERVICE_QUERY_STATUS,
	rightStop:      windows.SERVICE_STOP | windows.SERVICE_QUERY_STATUS,
	rightUninstall: windows.DELETE | windows.SERVICE_STOP | windows.SERVICE_QUERY_STATUS,
}

func (m *winManager) Open(name string, r right) (service, error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	h, err := windows.OpenService(m.h, p, accessMask[r])
	if err != nil {
		return nil, wrap(err)
	}
	return &winService{&mgr.Service{Name: name, Handle: h}}, nil
}

// Create goes through mgr.CreateService, which quotes the executable and the
// arguments, applies the description, the SID type and the delayed start, and
// deletes the service again if one of those fails.
func (m *winManager) Create(s spec) (service, error) {
	cfg := mgr.Config{
		ServiceType:      windows.SERVICE_WIN32_OWN_PROCESS,
		StartType:        [...]uint32{mgr.StartAutomatic, mgr.StartManual, mgr.StartDisabled}[s.StartType],
		ErrorControl:     mgr.ErrorNormal,
		ServiceStartName: s.StartName,
		DisplayName:      s.DisplayName,
		Description:      s.Description,
		DelayedAutoStart: s.DelayedAutoStart,
	}
	if s.RestrictedSID {
		cfg.SidType = windows.SERVICE_SID_TYPE_RESTRICTED
	}
	sv, err := (&mgr.Mgr{Handle: m.h}).CreateService(s.Name, s.Exe, cfg, s.Args...)
	if err != nil {
		return nil, wrap(err)
	}
	return &winService{sv}, nil
}

// RegisterEventSource does what eventlog.InstallAsEventCreate does (same key,
// same values), but through registerSource, so that a key this call created is
// removed again when a value write fails, and a key that existed is never
// touched.
func (m *winManager) RegisterEventSource(name string) (bool, error) {
	const parent = `SYSTEM\CurrentControlSet\Services\EventLog\Application`
	appkey, err := registry.OpenKey(registry.LOCAL_MACHINE, parent, registry.CREATE_SUB_KEY)
	if err != nil {
		return false, err
	}
	defer appkey.Close()
	var sk registry.Key
	defer func() {
		if sk != 0 {
			sk.Close()
		}
	}()
	// The parent is opened with CREATE_SUB_KEY only, as x/sys does: RegDeleteKey
	// documents that the access rights of its hKey do not affect the delete
	// (the subkey is opened with DELETE).
	return registerSource(name,
		func() (bool, error) {
			k, existed, err := registry.CreateKey(appkey, name, registry.SET_VALUE)
			if err == nil {
				sk = k
			}
			return existed, err
		},
		func() (sourceState, error) {
			// The parent is opened for CREATE_SUB_KEY only: open the subkey
			// for reading on its own.
			k, err := registry.OpenKey(appkey, name, registry.QUERY_VALUE|registry.ENUMERATE_SUB_KEYS)
			if err != nil {
				return sourceState{}, err
			}
			defer k.Close()
			return readSource(k)
		},
		func() error {
			if err := sk.SetDWordValue("CustomSource", 1); err != nil {
				return err
			}
			if err := sk.SetExpandStringValue("EventMessageFile", sourceMsgFile); err != nil {
				return err
			}
			return sk.SetDWordValue("TypesSupported", sourceTypes)
		},
		func() error {
			sk.Close()
			sk = 0
			return registry.DeleteKey(appkey, name)
		},
	)
}

// readSource reads the values (name, type, data) and subkey names of k.
func readSource(k registry.Key) (sourceState, error) {
	subs, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return sourceState{}, err
	}
	names, err := k.ReadValueNames(-1)
	if err != nil {
		return sourceState{}, err
	}
	st := sourceState{values: map[string]string{}, subkeys: subs}
	for _, n := range names {
		_, typ, err := k.GetValue(n, nil)
		if err != nil {
			return sourceState{}, err
		}
		switch typ {
		case registry.DWORD:
			v, _, err := k.GetIntegerValue(n)
			if err != nil {
				return sourceState{}, err
			}
			st.values[strings.ToLower(n)] = fmt.Sprintf("dword:%d", v)
		case registry.EXPAND_SZ:
			v, _, err := k.GetStringValue(n)
			if err != nil {
				return sourceState{}, err
			}
			st.values[strings.ToLower(n)] = "expand:" + v
		default:
			st.values[strings.ToLower(n)] = fmt.Sprintf("type:%d", typ)
		}
	}
	return st, nil
}

func (m *winManager) UnregisterEventSource(name string) error { return eventlog.Remove(name) }

type winService struct{ s *mgr.Service }

func (w *winService) Close() error  { return w.s.Close() }
func (w *winService) Delete() error { return wrap(w.s.Delete()) }

func (w *winService) Start(args []string) error { return wrap(w.s.Start(args...)) }

func convert(st svc.Status) ServiceStatus {
	return ServiceStatus{
		State: State(st.State), PID: st.ProcessId,
		Win32ExitCode: st.Win32ExitCode, ServiceSpecificExitCode: st.ServiceSpecificExitCode,
	}
}

func (w *winService) Stop() (ServiceStatus, error) {
	st, err := w.s.Control(svc.Stop)
	return convert(st), wrap(err)
}

func (w *winService) Query() (ServiceStatus, error) {
	st, err := w.s.Query()
	return convert(st), wrap(err)
}

// requiredPrivilegesInfo is SERVICE_REQUIRED_PRIVILEGES_INFOW.
type requiredPrivilegesInfo struct{ privileges *uint16 }

func (w *winService) SetRequiredPrivileges(names []string) error {
	block := multiString(names)
	info := requiredPrivilegesInfo{&block[0]}
	err := windows.ChangeServiceConfig2(w.s.Handle, windows.SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO,
		(*byte)(unsafe.Pointer(&info)))
	runtime.KeepAlive(block)
	return wrap(err)
}

func (w *winService) SetRecovery(actions []RecoveryAction, reset time.Duration) error {
	as := make([]mgr.RecoveryAction, len(actions))
	for i, a := range actions {
		as[i] = mgr.RecoveryAction{Type: mgr.NoAction, Delay: a.Delay}
		if a.Type == ActionRestart {
			as[i].Type = mgr.ServiceRestart
		}
	}
	return wrap(w.s.SetRecoveryActions(as, uint32(reset/time.Second)))
}

// SetRecoveryOnNonCrash sets the failure actions flag. Microsoft documents
// that the change takes effect the next time the system is started.
func (w *winService) SetRecoveryOnNonCrash(on bool) error {
	return wrap(w.s.SetRecoveryActionsOnNonCrashFailures(on))
}

var procSetServiceObjectSecurity = windows.NewLazySystemDLL("advapi32.dll").NewProc("SetServiceObjectSecurity")

// SetSecurity installs the DACL of sddl on the service object. x/sys has no
// wrapper for SetServiceObjectSecurity, hence the direct call.
func (w *winService) SetSecurity(sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	r, _, e := procSetServiceObjectSecurity.Call(uintptr(w.s.Handle),
		uintptr(windows.DACL_SECURITY_INFORMATION), uintptr(unsafe.Pointer(sd)))
	runtime.KeepAlive(sd)
	if r == 0 {
		return wrap(e)
	}
	return nil
}

func openEventSink(source string) (eventSink, error) {
	l, err := eventlog.Open(source)
	if err != nil {
		return nil, wrap(err)
	}
	return l, nil
}
