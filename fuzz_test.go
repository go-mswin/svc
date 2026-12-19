// Copyright (c) the go-mswin authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package svc

import (
	"strings"
	"testing"
)

// The corpus lives in testdata/fuzz/<FuzzName>; `go test` replays it.

func FuzzValidateName(f *testing.F) {
	for _, s := range []string{"demo", "", "a b", "a/b", strings.Repeat("a", 81), "é"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if ValidateName(s) != nil {
			return
		}
		if s == "" || len(s) > maxName || strings.ContainsAny(s, " \\/\"\x00") {
			t.Fatalf("accepted %q", s)
		}
	})
}

func FuzzValidateExe(f *testing.F) {
	for _, s := range []string{`C:\a.exe`, `\\?\C:\a.exe`, `C:\a\..\b.exe`, `C:\a"b.exe`, "C:\\a\x00.exe", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if ValidateExe(s) != nil {
			return
		}
		if len(s) < 7 || s[1:3] != `:\` || strings.ContainsAny(s, "\"<>|*?/\x00") ||
			strings.Contains(s, `\..\`) || strings.Contains(s, `\\`) || !strings.HasSuffix(strings.ToLower(s), ".exe") {
			t.Fatalf("accepted %q", s)
		}
		// No environment expansion, no alternate data stream, no bound overrun.
		if strings.Contains(s, "%") || strings.Contains(s[2:], ":") || len(s) > maxExe {
			t.Fatalf("accepted %q", s)
		}
	})
}

func FuzzValidateSDDL(f *testing.F) {
	for _, s := range []string{DefaultSDDL, "D:(A;;GA;;;WD)", "O:BAD:(A;;GA;;;BA)", "D:P(A;;0x1F01FF;;;S-1-5-18)", "D:(", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if ValidateSDDL(s) != nil {
			return
		}
		// A lone DACL that allows BA or SY, with no other component.
		if !strings.HasPrefix(s, "D:") || strings.Contains(s, "O:") || strings.Contains(s, "S:") ||
			strings.Contains(s, "G:") || !(strings.Contains(s, ";BA)") || strings.Contains(s, ";SY)") ||
			strings.Contains(s, ";S-1-5-18)") || strings.Contains(s, ";S-1-5-32-544)")) {
			t.Fatalf("accepted %q", s)
		}
		// A Deny ACE first can lock the administrators out: refused.
		if i := strings.Index(s, "("); i >= 0 && strings.HasPrefix(s[i:], "(D;") {
			t.Fatalf("accepted a leading Deny: %q", s)
		}
	})
}

func FuzzValidatePrivileges(f *testing.F) {
	f.Add("SeChangeNotifyPrivilege", "SeTcbPrivilege")
	f.Add("SeTcbPrivilege", "SeTcbPrivilege")
	f.Add("", "x")
	f.Fuzz(func(t *testing.T, a, b string) {
		if ValidatePrivileges([]string{a, b}) != nil {
			return
		}
		if a == b || !knownPrivileges[a] || !knownPrivileges[b] {
			t.Fatalf("accepted %q %q", a, b)
		}
		block := multiString([]string{a, b})
		if len(block) != len(a)+len(b)+3 || block[len(block)-1] != 0 || block[len(block)-2] != 0 {
			t.Fatalf("bad block for %q %q", a, b)
		}
	})
}

func FuzzValidateArgs(f *testing.F) {
	f.Add("--service", "x")
	f.Add("a\x00", "")
	f.Fuzz(func(t *testing.T, a, b string) {
		if ValidateArgs([]string{a, b}) != nil {
			return
		}
		if strings.ContainsRune(a+b, 0) || strings.Contains(a+b, "%") || len(a)+len(b) > maxArgsBytes {
			t.Fatalf("accepted %q %q", a, b)
		}
	})
}
