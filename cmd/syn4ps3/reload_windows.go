//go:build windows

package main

import "context"

// watchReloadSignal is a no-op on Windows where SIGHUP is unavailable.
func watchReloadSignal(_ context.Context, _ func()) {}
