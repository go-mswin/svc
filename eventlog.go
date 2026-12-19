// Copyright (c) the go-mswin authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

package svc

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
)

// Event identifiers written by [EventLogHandler]: one per severity.
const (
	EventIDInfo    uint32 = 1
	EventIDWarning uint32 = 2
	EventIDError   uint32 = 3
)

// maxEventMessage bounds one event, in bytes (this package's own limit).
const maxEventMessage = 30000

// eventSink is the Windows event log: *eventlog.Log in the Windows build.
type eventSink interface {
	Info(eid uint32, msg string) error
	Warning(eid uint32, msg string) error
	Error(eid uint32, msg string) error
	Close() error
}

// newEventSink is a seam; the Windows build opens the event log.
var newEventSink = openEventSink

// eventCore is shared by a handler and every handler derived from it.
type eventCore struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	sink eventSink
}

// EventLogHandler is a [slog.Handler] that writes each record to the Windows
// event log, as one event whose text is the record in slog's key=value form
// (the event log stamps the time itself). Info and Debug records become
// information events, Warn warnings, Error and above errors.
type EventLogHandler struct {
	core *eventCore
	text slog.Handler
}

// NewEventLogHandler opens the event log for source, which must be a valid
// service name; Install registers a source named after the service. Off
// Windows it returns ErrUnsupported. opts may be nil.
func NewEventLogHandler(source string, opts *slog.HandlerOptions) (*EventLogHandler, error) {
	if err := ValidateName(source); err != nil {
		return nil, err
	}
	sink, err := newEventSink(source)
	if err != nil {
		return nil, err
	}
	return newEventLogHandler(sink, opts), nil
}

func newEventLogHandler(sink eventSink, opts *slog.HandlerOptions) *EventLogHandler {
	var o slog.HandlerOptions
	if opts != nil {
		o = *opts
	}
	user := o.ReplaceAttr
	o.ReplaceAttr = func(groups []string, a slog.Attr) slog.Attr {
		if len(groups) == 0 && a.Key == slog.TimeKey && a.Value.Kind() == slog.KindTime {
			return slog.Attr{}
		}
		if user != nil {
			return user(groups, a)
		}
		return a
	}
	c := &eventCore{sink: sink}
	return &EventLogHandler{core: c, text: slog.NewTextHandler(&c.buf, &o)}
}

// Enabled reports whether the level is logged.
func (h *EventLogHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return h.text.Enabled(ctx, l)
}

// Handle writes the record as one event.
func (h *EventLogHandler) Handle(ctx context.Context, r slog.Record) error {
	c := h.core
	c.mu.Lock()
	defer c.mu.Unlock()
	c.buf.Reset()
	_ = h.text.Handle(ctx, r) // a bytes.Buffer never fails
	msg := strings.TrimRight(c.buf.String(), "\n")
	if len(msg) > maxEventMessage {
		msg = strings.ToValidUTF8(msg[:maxEventMessage], "") + " [truncated]"
	}
	switch {
	case r.Level >= slog.LevelError:
		return c.sink.Error(EventIDError, msg)
	case r.Level >= slog.LevelWarn:
		return c.sink.Warning(EventIDWarning, msg)
	}
	return c.sink.Info(EventIDInfo, msg)
}

// WithAttrs returns a handler whose records carry attrs.
func (h *EventLogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &EventLogHandler{core: h.core, text: h.text.WithAttrs(attrs)}
}

// WithGroup returns a handler that qualifies the attributes with name.
func (h *EventLogHandler) WithGroup(name string) slog.Handler {
	return &EventLogHandler{core: h.core, text: h.text.WithGroup(name)}
}

// Close closes the event log; it affects every handler derived from h.
func (h *EventLogHandler) Close() error { return h.core.sink.Close() }
