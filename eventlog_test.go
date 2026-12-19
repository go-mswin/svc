// Copyright (c) the go-mswin authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package svc

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

type event struct {
	kind string
	eid  uint32
	msg  string
}

type fakeSink struct {
	events []event
	err    error
	closed int
}

func (f *fakeSink) add(k string, eid uint32, m string) error {
	f.events = append(f.events, event{k, eid, m})
	return f.err
}
func (f *fakeSink) Info(e uint32, m string) error    { return f.add("info", e, m) }
func (f *fakeSink) Warning(e uint32, m string) error { return f.add("warning", e, m) }
func (f *fakeSink) Error(e uint32, m string) error   { return f.add("error", e, m) }
func (f *fakeSink) Close() error                     { f.closed++; return f.err }

func TestEventLogLevels(t *testing.T) {
	sink := &fakeSink{}
	l := slog.New(newEventLogHandler(sink, &slog.HandlerOptions{Level: slog.LevelDebug}))
	l.Debug("d")
	l.Info("i", "k", 1)
	l.Warn("w")
	l.Error("e")
	want := []event{
		{"info", 1, "level=DEBUG msg=d"},
		{"info", 1, "level=INFO msg=i k=1"},
		{"warning", 2, "level=WARN msg=w"},
		{"error", 3, "level=ERROR msg=e"},
	}
	if fmt.Sprint(sink.events) != fmt.Sprint(want) {
		t.Errorf("got %v\nwant %v", sink.events, want)
	}
}

func TestEventLogEnabledAndNilOptions(t *testing.T) {
	h := newEventLogHandler(&fakeSink{}, nil)
	if h.Enabled(context.Background(), slog.LevelDebug) || !h.Enabled(context.Background(), slog.LevelInfo) {
		t.Error("default level must be Info")
	}
}

func TestEventLogDerivedHandlersShareTheCore(t *testing.T) {
	sink := &fakeSink{}
	l := slog.New(newEventLogHandler(sink, nil)).With("a", 1).WithGroup("g")
	l.Info("m", "b", 2)
	if len(sink.events) != 1 || sink.events[0].msg != "level=INFO msg=m a=1 g.b=2" {
		t.Errorf("got %v", sink.events)
	}
}

func TestEventLogReplaceAttr(t *testing.T) {
	sink := &fakeSink{}
	h := newEventLogHandler(sink, &slog.HandlerOptions{ReplaceAttr: func(g []string, a slog.Attr) slog.Attr {
		if a.Key == "secret" {
			return slog.Attr{}
		}
		return a
	}})
	l := slog.New(h)
	l.Info("m", "secret", "x", "time", "kept-in-group-only")
	l.WithGroup("g").Info("m", "time", "t")
	if sink.events[0].msg != "level=INFO msg=m time=kept-in-group-only" ||
		sink.events[1].msg != "level=INFO msg=m g.time=t" {
		t.Errorf("got %v", sink.events)
	}
	if strings.Contains(sink.events[0].msg, "secret") {
		t.Error("user ReplaceAttr ignored")
	}
}

func TestEventLogTruncates(t *testing.T) {
	sink := &fakeSink{}
	l := slog.New(newEventLogHandler(sink, nil))
	// Multi-byte text, so the cut falls inside a rune.
	l.Info(strings.Repeat("é", maxEventMessage))
	got := sink.events[0].msg
	if !utf8.ValidString(got) || !strings.HasSuffix(got, " [truncated]") || len(got) > maxEventMessage+len(" [truncated]") {
		t.Errorf("bad truncation: %d bytes, valid=%v", len(got), utf8.ValidString(got))
	}
}

func TestEventLogErrorsAndClose(t *testing.T) {
	sink := &fakeSink{err: errBoom}
	h := newEventLogHandler(sink, nil)
	for _, lv := range []slog.Level{slog.LevelInfo, slog.LevelWarn, slog.LevelError} {
		r := slog.NewRecord(time.Time{}, lv, "m", 0)
		if err := h.Handle(context.Background(), r); !errors.Is(err, errBoom) {
			t.Errorf("%v: %v", lv, err)
		}
	}
	if err := h.Close(); !errors.Is(err, errBoom) || sink.closed != 1 {
		t.Errorf("close: %v %d", err, sink.closed)
	}
}

func TestNewEventLogHandler(t *testing.T) {
	old := newEventSink
	t.Cleanup(func() { newEventSink = old })
	refused(t, "source", func() error { _, err := NewEventLogHandler("a b", nil); return err }())
	newEventSink = func(string) (eventSink, error) { return nil, errBoom }
	if _, err := NewEventLogHandler("demo", nil); !errors.Is(err, errBoom) {
		t.Errorf("open: %v", err)
	}
	var src string
	newEventSink = func(s string) (eventSink, error) { src = s; return &fakeSink{}, nil }
	h, err := NewEventLogHandler("demo", nil)
	if err != nil || h == nil || src != "demo" {
		t.Errorf("got %v %v %q", h, err, src)
	}
}
