// Copyright (c) the go-mswin authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package svc

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func refused(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, ErrInvalid) {
		t.Errorf("%s: got %v, want ErrInvalid", what, err)
	}
}

func TestValidateName(t *testing.T) {
	for _, n := range []string{"a", "My.Svc_1-x", strings.Repeat("a", 80)} {
		if err := ValidateName(n); err != nil {
			t.Errorf("%q: %v", n, err)
		}
	}
	for _, n := range []string{"", strings.Repeat("a", 81), "a b", "a/b", `a\b`, "é", "a\x00"} {
		refused(t, n, ValidateName(n))
	}
}

func TestValidateText(t *testing.T) {
	refused(t, "utf8", validateText("x", "\xff", 10))
	refused(t, "long", validateText("x", "abcdef", 5))
	refused(t, "control", validateText("x", "a\nb", 10))
	if err := validateText("x", "été", 3); err != nil {
		t.Error(err)
	}
}

func TestValidateExe(t *testing.T) {
	for _, p := range []string{`C:\a.exe`, `c:\Program Files\x y\svc.EXE`} {
		if err := ValidateExe(p); err != nil {
			t.Errorf("%q: %v", p, err)
		}
	}
	for _, p := range []string{
		"", "svc.exe", `C:svc.exe`, `C:\`, `1:\a.exe`, `C/\a.exe`, `\\host\share\a.exe`, `\\?\C:\a.exe`,
		`C:\a\..\b.exe`, `C:\a\.\b.exe`, `C:\\a.exe`, `C:\a.\b.exe`, `C:\a \b.exe`, `C:\a"b.exe`,
		`C:\a|b.exe`, `C:\a/b.exe`, `C:\a.exe `, `C:\a.txt`, "C:\\a\x00.exe", "C:\\a\n.exe",
		`C:\` + strings.Repeat("a", 1024) + ".exe",
	} {
		refused(t, p, ValidateExe(p))
	}
}

func TestValidateArgs(t *testing.T) {
	if err := ValidateArgs([]string{"--a", "b c", ""}); err != nil {
		t.Error(err)
	}
	refused(t, "count", ValidateArgs(make([]string, 65)))
	refused(t, "nul", ValidateArgs([]string{"a\x00"}))
	refused(t, "total", ValidateArgs([]string{strings.Repeat("a", 5000), strings.Repeat("b", 5000)}))
}

func TestValidatePrivileges(t *testing.T) {
	if err := ValidatePrivileges([]string{"SeChangeNotifyPrivilege", "SeTcbPrivilege"}); err != nil {
		t.Error(err)
	}
	if err := ValidatePrivileges(nil); err != nil {
		t.Error(err)
	}
	refused(t, "unknown", ValidatePrivileges([]string{"SeBogusPrivilege"}))
	refused(t, "case", ValidatePrivileges([]string{"sechangenotifyprivilege"}))
	refused(t, "dup", ValidatePrivileges([]string{"SeTcbPrivilege", "SeTcbPrivilege"}))
	if len(knownPrivileges) != 36 {
		t.Errorf("%d known privileges, want the 36 of Microsoft Learn", len(knownPrivileges))
	}
}

func TestMultiString(t *testing.T) {
	got := multiString([]string{"Ab", "C"})
	want := []uint16{'A', 'b', 0, 'C', 0, 0}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if got := multiString(nil); !reflect.DeepEqual(got, []uint16{0}) {
		t.Errorf("empty: %v", got)
	}
}

func TestValidateSDDL(t *testing.T) {
	for _, s := range []string{
		DefaultSDDL,
		"D:(A;;GA;;;BA)",
		"D:PAI(A;CIOI;0x1F01FF;;;S-1-5-18)",
		"D:ARP(A;;GRGX;;;SY)(D;;WD;;;BU)(A;;CCLCSWRPWPDTLOCRRC;;;AU)",
		"D:(A;;0xAbC;;;S-1-5-80-123-456)(A;;GA;;;BA)",
		"D:(A;;GA;;;S-1-5-32-544)",
	} {
		if err := ValidateSDDL(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{
		"", "D:", "O:BAD:(A;;GA;;;BA)", "D:(A;;GA;;;BA)S:(AU;;GA;;;WD)", "G:BA", "D:X(A;;GA;;;BA)",
		"D:P", "D:P(A;;GA;;;BA", "D:()", "D:(A;;GA;;;BA)(", "D:(A;;GA;;;BA))(",
		"D:(A;;GA;;;)", "D:(A;;GA;;BA)", "D:(A;;GA;x;;BA)", "D:(A;;GA;;x;BA)", "D:(X;;GA;;;BA)",
		"D:(AU;;GA;;;BA)", "D:(A;ZZ;GA;;;BA)", "D:(A;CIO;GA;;;BA)", "D:(A;;;;;BA)", "D:(A;;G;;;BA)",
		"D:(A;;GZ;;;BA)", "D:(A;;0x;;;BA)", "D:(A;;0x123456789;;;BA)", "D:(A;;0xZZ;;;BA)",
		"D:(A;;GA;;;ZZ)", "D:(A;;GA;;;S-2-1)", "D:(A;;GA;;;S-1-x)", "D:(A;;GA;;;S-1-)",
		"D:(A;;GA;;;S-1-12345678901)", "D:(A;;GA;;;WD)", "D:(D;;GA;;;BA)", "D:(A;;GA;;;BU)(D;;GA;;;SY)",
		"D:" + strings.Repeat("(A;;GA;;;BA)", 400),
	} {
		refused(t, s, ValidateSDDL(s))
	}
}

func TestRecoveryResolve(t *testing.T) {
	a, reset, err := Recovery{}.resolve()
	if err != nil || reset != 24*time.Hour || len(a) != 3 ||
		a[0] != (RecoveryAction{ActionRestart, 5 * time.Second}) ||
		a[1] != (RecoveryAction{ActionRestart, 30 * time.Second}) || a[2].Type != ActionNone {
		t.Errorf("default: %v %v %v", a, reset, err)
	}
	a, reset, err = Recovery{Disabled: true, ResetPeriod: time.Hour}.resolve()
	if err != nil || len(a) != 1 || a[0].Type != ActionNone || reset != time.Hour {
		t.Errorf("disabled: %v %v %v", a, reset, err)
	}
	in := []RecoveryAction{{ActionRestart, time.Second}, {ActionNone, 0}}
	a, _, err = Recovery{Actions: in}.resolve()
	if err != nil || !reflect.DeepEqual(a, in) {
		t.Errorf("custom: %v %v", a, err)
	}
	a[0].Delay = time.Hour
	if in[0].Delay != time.Second {
		t.Error("resolve aliases the caller's slice")
	}
	for name, r := range map[string]Recovery{
		"negative reset": {ResetPeriod: -1},
		"huge reset":     {ResetPeriod: 366 * 24 * time.Hour},
		"disabled+acts":  {Disabled: true, Actions: in},
		"too many":       {Actions: make([]RecoveryAction, 9)},
		"reboot":         {Actions: []RecoveryAction{{Type: ActionType(7)}}},
		"negative delay": {Actions: []RecoveryAction{{Type: ActionRestart, Delay: -1}}},
		"huge delay":     {Actions: []RecoveryAction{{Type: ActionRestart, Delay: 25 * time.Hour}}},
	} {
		_, _, err := r.resolve()
		refused(t, name, err)
	}
}

func TestConfigResolve(t *testing.T) {
	s, err := goodConfig().resolve()
	if err != nil {
		t.Fatal(err)
	}
	if s.DisplayName != "demo" || s.StartName != `NT SERVICE\demo` || s.SDDL != DefaultSDDL || s.RestrictedSID {
		t.Errorf("defaults: %+v", s)
	}
	for acc, want := range map[Account]string{
		AccountLocalSystem: "", AccountLocalService: `NT AUTHORITY\LocalService`,
		AccountNetworkService: `NT AUTHORITY\NetworkService`,
	} {
		c := goodConfig()
		c.Account = acc
		if s, err := c.resolve(); err != nil || s.StartName != want {
			t.Errorf("account %d: %q %v", acc, s.StartName, err)
		}
	}
	c := goodConfig()
	c.StartType, c.RestrictedSID, c.SDDL = StartManual, true, "D:(A;;GA;;;SY)"
	if s, err := c.resolve(); err != nil || !s.RestrictedSID || s.StartType != StartManual || s.SDDL != c.SDDL {
		t.Errorf("explicit: %+v %v", s, err)
	}
	c = goodConfig()
	c.DelayedAutoStart = true
	if _, err := c.resolve(); err != nil {
		t.Errorf("delayed automatic: %v", err)
	}

	bad := map[string]func(*Config){
		"name":      func(c *Config) { c.Name = "a b" },
		"display":   func(c *Config) { c.DisplayName = "a\nb" },
		"desc":      func(c *Config) { c.Description = "a\x00" },
		"exe":       func(c *Config) { c.Exe = "x" },
		"args":      func(c *Config) { c.Args = []string{"\x00"} },
		"account":   func(c *Config) { c.Account = Account(9) },
		"start":     func(c *Config) { c.StartType = StartType(9) },
		"neg start": func(c *Config) { c.StartType = StartType(-1) },
		"delayed":   func(c *Config) { c.DelayedAutoStart, c.StartType = true, StartManual },
		"priv":      func(c *Config) { c.RequiredPrivileges = []string{"x"} },
		"recovery":  func(c *Config) { c.Recovery.ResetPeriod = -1 },
		"sddl":      func(c *Config) { c.SDDL = "D:(A;;GA;;;WD)" },
	}
	for name, mutate := range bad {
		c := goodConfig()
		mutate(&c)
		_, err := c.resolve()
		refused(t, name, err)
	}
}
