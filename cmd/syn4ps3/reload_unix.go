//go:build !windows

package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

// watchReloadSignal invokes onReload whenever SIGHUP is received until ctx is cancelled.
func watchReloadSignal(ctx context.Context, onReload func()) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	go func() {
		defer signal.Stop(ch)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ch:
				onReload()
			}
		}
	}()
}
