// Copyright (c) the go-mswin authors. All rights reserved.
//
// SPDX-License-Identifier: BSD-3-Clause

//go:build !windows

package svc

// Off Windows there is no Service Control Manager: the process is never a
// service, Run uses console mode, and management returns ErrUnsupported.

func platformIsService() (bool, error) { return false, nil }

func platformRun(string, Handler) error { return ErrUnsupported }

func openSCM(bool) (manager, error) { return nil, ErrUnsupported }

func openEventSink(string) (eventSink, error) { return nil, ErrUnsupported }
