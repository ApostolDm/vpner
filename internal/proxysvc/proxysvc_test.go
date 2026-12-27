package proxysvc

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func newTestService(start func(context.Context, string, func()) error) *Service {
	return &Service{
		process:     make(map[string]*procEntry),
		start:       start,
		startGrace:  30 * time.Millisecond,
		baseBackoff: 5 * time.Millisecond,
		maxBackoff:  20 * time.Millisecond,
		healthyRun:  time.Hour,
	}
}

func TestSupervisorRestartsCrashedChain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		svc := newTestService(func(ctx context.Context, name string, launched func()) error {
			n := calls.Add(1)
			launched()
			if n >= 4 {
				<-ctx.Done()
				return ctx.Err()
			}
			time.Sleep(40 * time.Millisecond)
			return fmt.Errorf("crash %d", n)
		})
		defer svc.StopAll()
		if err := svc.StartOne("c"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(150 * time.Millisecond)
		if got := svc.Runtimes()["c"]; got.Restarts != 3 || got.LastExit != "crash 3" {
			t.Fatalf("unexpected runtime: %+v", got)
		}
		if err := svc.StopOne("c"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Second)
		if svc.IsRunning("c") || calls.Load() != 4 {
			t.Fatalf("unexpected status after stop: starts=%d", calls.Load())
		}
	})
}

func TestInitialFailureNotSupervised(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		badConfig := errors.New("bad config")
		var calls int
		svc := newTestService(func(ctx context.Context, name string, launched func()) error {
			calls++
			if calls == 1 {
				time.Sleep(time.Minute) // validation can exceed the grace period
			} else {
				launched()
			}
			return badConfig
		})
		defer svc.StopAll()
		for n := 1; n <= 2; n++ {
			if err := svc.StartOne("c"); !errors.Is(err, badConfig) {
				t.Fatalf("expected launch error, got %v", err)
			}
			if svc.IsRunning("c") || calls != n {
				t.Fatalf("failed process remained registered or restarted: calls=%d", calls)
			}
		}
	})
}

func TestStopBeforeRestartWaitsForExit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var live atomic.Bool
		svc := newTestService(func(ctx context.Context, name string, launched func()) error {
			if live.Swap(true) {
				return errors.New("inbound port still in use")
			}
			launched()
			<-ctx.Done()
			time.Sleep(time.Second)
			live.Store(false)
			return ctx.Err()
		})
		defer svc.StopAll()
		for range 2 {
			if err := svc.StartOne("c"); err != nil {
				t.Fatal(err)
			}
			if !svc.IsRunning("c") {
				t.Fatal("fresh process lost")
			}
			if err := svc.StopOne("c"); err != nil {
				t.Fatal(err)
			}
			if live.Load() {
				t.Fatal("StopOne returned before the process released its port")
			}
		}
	})
}

func TestAutoStartOverlapsGracePeriods(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		badConfig := errors.New("bad config")
		svc := newTestService(func(ctx context.Context, name string, launched func()) error {
			if name == "bad" {
				return badConfig
			}
			launched()
			<-ctx.Done()
			return ctx.Err()
		})
		defer svc.StopAll()
		start := time.Now()
		err := svc.startChains(t.Context(), func() ([]string, error) {
			return []string{"a", "bad", "b", "c"}, nil
		})
		if !errors.Is(err, badConfig) || len(svc.Runtimes()) != 3 || svc.IsRunning("bad") {
			t.Fatalf("autostart status: %v, %v", err, svc.Runtimes())
		}
		if time.Since(start) != svc.startGrace {
			t.Fatalf("starting 3 chains took %s, expected %s", time.Since(start), svc.startGrace)
		}
	})
}

func TestAutoStartCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		svc := newTestService(func(ctx context.Context, name string, launched func()) error {
			// Cancellation must also interrupt format probing before launch.
			if name != "probing" {
				launched()
			}
			<-ctx.Done()
			return ctx.Err()
		})
		defer svc.StopAll()
		if err := svc.StartOne("manual"); err != nil {
			t.Fatal(err)
		}
		result := make(chan error, 1)
		go func() {
			result <- svc.startChains(ctx, func() ([]string, error) {
				return []string{"manual", "probing", "starting"}, nil
			})
		}()
		synctest.Wait()
		if len(svc.Runtimes()) != 3 {
			t.Fatalf("unexpected startup state: %+v", svc.Runtimes())
		}
		cancel()
		if err := <-result; !errors.Is(err, context.Canceled) {
			t.Fatalf("startup result: %v", err)
		}
		if len(svc.Runtimes()) != 1 || !svc.IsRunning("manual") {
			t.Fatalf("cancellation affected unrelated chains: %+v", svc.Runtimes())
		}
	})
}

func TestStopDuringStartup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		svc := newTestService(func(ctx context.Context, name string, launched func()) error {
			launched()
			<-ctx.Done()
			return ctx.Err()
		})
		result := make(chan error, 1)
		go func() { result <- svc.StartOne("c") }()
		synctest.Wait()
		if svc.IsRunning("c") || svc.Runtimes()["c"].Running {
			t.Fatal("startup reported successful before the grace period")
		}
		if err := svc.StartOne("c"); err == nil {
			t.Fatal("duplicate start accepted")
		}
		svc.StopAll()
		if err := <-result; !errors.Is(err, context.Canceled) || svc.IsRunning("c") {
			t.Fatalf("unexpected startup result: %v", err)
		}
	})
}
