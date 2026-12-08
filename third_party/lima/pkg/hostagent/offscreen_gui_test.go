// SPDX-FileCopyrightText: Copyright The Lima Authors
// SPDX-License-Identifier: Apache-2.0

package hostagent

import (
	"context"
	"errors"
	"testing"
)

func TestOffscreenGUIWaitsForHostShutdown(t *testing.T) {
	stopErr := errors.New("driver shutdown failed")
	stopping := make(chan struct{})
	finish := make(chan struct{})
	err := runOffscreenGUI(t.Context(), func(ctx context.Context) error {
		<-stopping
		if ctx.Err() != nil {
			t.Error("view context cancelled while the driver was still stopping")
		}
		close(finish)
		<-ctx.Done()
		return nil
	}, func(<-chan struct{}) error {
		close(stopping)
		<-finish
		return stopErr
	})
	if !errors.Is(err, stopErr) {
		t.Fatalf("driver shutdown error was lost: %v", err)
	}
}

func TestOffscreenGUIFailureRequestsHostShutdown(t *testing.T) {
	viewErr := errors.New("view failed")
	err := runOffscreenGUI(t.Context(), func(context.Context) error {
		return viewErr
	}, func(viewClosed <-chan struct{}) error {
		<-viewClosed
		return nil
	})
	if !errors.Is(err, viewErr) {
		t.Fatalf("view error was lost: %v", err)
	}
}
