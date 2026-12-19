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
		"D:ARP(A;;GRGXGWSDWD;;;SY)(D;;WD;;;BU)(A;;CCLCSWRPDTLOCRRC;;;AU)",
		"D:(A;;0xA9c;;;S-1-5-80-123-456)(A;;GA;;;BA)",
		"D:(A;;GA;;;BA)(D;;WDWO;;;WD)(A;;GR;;;S-1-1-0)",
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
		// Each guard of the parser, with a valid administrator ACE beside it so
		// that only the guard under test can refuse.
		// (Read-only rights GR: a refusal must come from the guard, not from the
		// privileged-rights rule.)
		"(A;;GA;;;BA)", "D:(A;ZZ;GR;;;SY)(A;;GA;;;BA)", "D:(A;;GR;;;ZZ)(A;;GA;;;BA)",
		"D:(X;;GR;;;SY)(A;;GA;;;BA)", "D:(A;;0x000000001;;;WD)(A;;GA;;;BA)", "D:(A;;0x+1;;;WD)(A;;GA;;;BA)",
		"D:(A;;GR;;;S-1-)(A;;GA;;;BA)", "D:(A;;GR;;;S-1-5-/)(A;;GA;;;BA)", "D:(A;;GR;;;S-1-5-:)(A;;GA;;;BA)",
		"D:(A;;GR;;;5-18)(A;;GA;;;BA)", "D:(A;;GR;;;S-1-12345678901)(A;;GA;;;BA)",
		"D:(A;;GR;;;S-1-5-)(A;;GA;;;BA)", "D:(A;;GR;;;S-1-5-1x)(A;;GA;;;BA)",
		"D:(A;;GR;;;S-1-5-1234567890)(A;;GR;;;S-1-12345678901)(A;;GA;;;BA)",
	} {
		refused(t, s, ValidateSDDL(s))
	}
	for _, sid := range []string{"S-1-5-1234567890", "S-1-5-0", "S-1-5-9"} {
		if err := ValidateSDDL("D:(A;;GR;;;" + sid + ")(A;;GA;;;BA)"); err != nil {
			t.Errorf("%s is valid: %v", sid, err)
		}
	}
	for _, s := range []string{"D:(A;;0x00000001;;;BU)(A;;GA;;;BA)", "D:(A;;0x0;;;BU)(A;;GA;;;BA)"} {
		if err := ValidateSDDL(s); err != nil {
			t.Errorf("%q is valid: %v", s, err)
		}
	}
}

// The administrators must keep enough rights to repair and remove the service.
func TestSDDLAdminMinimumRights(t *testing.T) {
	for _, s := range []string{
		"D:(A;;LC;;;BA)",
		"D:(A;;LC;;;BA)(D;;GA;;;WD)(A;;GA;;;BA)",
		// One of the five missing in each.
		"D:(A;;DCWPLC;;;BA)", "D:(A;;SDDCWPLC;;;BA)", "D:(A;;WDSDWPLC;;;BA)",
		"D:(A;;WDSDDCLC;;;BA)", "D:(A;;WDSDDCWP;;;BA)",
		// Inherit-only grants do not count.
		"D:(A;IO;GA;;;BA)(A;;LC;;;BA)",
	} {
		refused(t, s, ValidateSDDL(s))
	}
	for _, s := range []string{
		"D:(A;;DCWP;;;BA)(A;;SDWDLC;;;SY)",
		"D:(A;;GRGXGWSDWD;;;BA)",
		"D:(A;;FA;;;BA)",
		"D:(A;;GA;;;SY)",
	} {
		if err := ValidateSDDL(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
}

func TestValidateExeLength(t *testing.T) {
	refused(t, "long", ValidateExe(`C:\`+strings.Repeat("a", maxExe)+".exe"))
	// More than maxExe bytes but fewer than maxExe characters: refused.
	refused(t, "bytes", ValidateExe(`C:\`+strings.Repeat("é", 600)+".exe"))
	if err := ValidateExe(`C:\` + strings.Repeat("é", 400) + ".exe"); err != nil {
		t.Error(err)
	}
}

func TestValidatePercentAndStream(t *testing.T) {
	refused(t, "percent exe", ValidateExe(`C:\a%b.exe`))
	refused(t, "stream", ValidateExe(`C:\a.txt:b.exe`))
	if err := ValidateExe(`C:\x\y.exe`); err != nil {
		t.Error(err)
	}
	refused(t, "percent arg", ValidateArgs([]string{"%PATH%"}))
}

// The rights field of a non-administrator ACE is parsed on its own: an empty
// or unknown code must be refused there, not only beside a failing ACE.
func TestSDDLRefusesBadRightsBesideValidAdmin(t *testing.T) {
	for _, s := range []string{
		"D:(A;;GA;;;BA)(A;;;;;BU)",
		"D:(A;;GA;;;BA)(A;;ZZ;;;BU)",
		"D:(A;;GA;;;BA)(A;;GRZZ;;;BU)",
	} {
		refused(t, s, ValidateSDDL(s))
	}
}

func TestHasFlag(t *testing.T) {
	if !hasFlag("CIIO", "IO") || hasFlag("CIOI", "IO") || hasFlag("", "IO") {
		t.Error("hasFlag")
	}
}

// TestSDDLRefusesSCMRightsForOthers: no DACL may grant SERVICE_CHANGE_CONFIG,
// SERVICE_STOP, WRITE_DAC or WRITE_OWNER to a SID other than Administrators
// and SYSTEM, whichever way the right is spelled.
func TestSDDLRefusesSCMRightsForOthers(t *testing.T) {
	grants := []string{
		"DC", "WP", "WD", "WO", "GA", "GW", "GX", "FA", "FW", "FX", // codes
		"0x2", "0x20", "0x40000", "0x80000", "0x10000000", "0x000F01FF", // masks
		"CCDC", "RPWP",
	}
	for _, sid := range []string{"BU", "WD", "AU", "LA", "S-1-5-21-1-2-3-1001", "S-1-5-32-545"} {
		for _, g := range grants {
			s := "D:(A;;GA;;;BA)(A;;" + g + ";;;" + sid + ")"
			err := ValidateSDDL(s)
			if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "only Administrators and SYSTEM") {
				t.Errorf("%q: got %v", s, err)
			}
		}
	}
	// Administrators and SYSTEM keep them; Deny ACEs and harmless rights pass.
	for _, s := range []string{
		"D:(A;;GA;;;BA)(A;;DCWPWDWO;;;SY)(A;;0x80000;;;S-1-5-18)(A;;WD;;;S-1-5-32-544)",
		"D:(A;;GA;;;BA)(D;;DCWPWDWOGA;;;BU)",
		"D:(A;;GA;;;BA)(A;;CCLCSWRPDTLOCRRCGR;;;BU)(A;;FR;;;AU)(A;;0x0;;;WD)",
	} {
		if err := ValidateSDDL(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
}

// TestSDDLRefusesDelete: DELETE (SD, 0x10000) lets its holder remove the
// service, so a non-administrator may not hold it, however it is spelled.
func TestSDDLRefusesDelete(t *testing.T) {
	for _, g := range []string{"SD", "0x10000", "0x00010000", "GA", "FA", "CCLCSWRPDTLOCRRCSDGR"} {
		s := "D:(A;;GA;;;BA)(A;;" + g + ";;;BU)"
		err := ValidateSDDL(s)
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: got %v", s, err)
		}
	}
	for _, s := range []string{"D:(A;;GA;;;BA)(A;;SD;;;SY)", "D:(A;;GA;;;BA)(D;;SD;;;BU)", "D:(A;;GA;;;BA)(A;;GR;;;BU)"} {
		if err := ValidateSDDL(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
}

// TestSDDLRefusesLockout: a DACL whose first effective administrator grant is
// preceded by a Deny ACE, or that has none, would lock everyone out.
func TestSDDLRefusesLockout(t *testing.T) {
	for _, s := range []string{
		"D:(D;;GA;;;WD)(A;;GA;;;BA)",
		"D:(A;IO;GA;;;BA)",
		"D:(A;OICIIO;GA;;;BA)",
		"D:(A;;0x0;;;BA)",
	} {
		refused(t, s, ValidateSDDL(s))
	}
	for _, s := range []string{
		"D:(A;;GA;;;BA)(D;;GA;;;WD)",
		"D:(A;CIOI;GA;;;BA)",
		"D:(A;OICI;GA;;;BA)",
	} {
		if err := ValidateSDDL(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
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
	if a, _, err = (Recovery{CrashOnly: true}).resolve(); err != nil || len(a) != 3 {
		t.Errorf("crash-only default: %v %v", a, err)
	}
	for name, r := range map[string]Recovery{
		"negative reset":  {ResetPeriod: -1},
		"subsecond":       {ResetPeriod: time.Millisecond},
		"huge reset":      {ResetPeriod: 366 * 24 * time.Hour},
		"disabled+acts":   {Disabled: true, Actions: in},
		"disabled+crash":  {Disabled: true, CrashOnly: true},
		"crash+norestart": {CrashOnly: true, Actions: []RecoveryAction{{Type: ActionNone}}},
		"too many":        {Actions: make([]RecoveryAction, 9)},
		"reboot":          {Actions: []RecoveryAction{{Type: ActionType(7)}}},
		"negative delay":  {Actions: []RecoveryAction{{Type: ActionRestart, Delay: -1}}},
		"huge delay":      {Actions: []RecoveryAction{{Type: ActionRestart, Delay: 25 * time.Hour}}},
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
