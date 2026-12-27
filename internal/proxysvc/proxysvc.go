package proxysvc

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/ApostolDmitry/vpner/internal/logx"
	"github.com/ApostolDmitry/vpner/internal/proxy"
)

type procEntry struct {
	cancel    context.CancelFunc
	ready     chan struct{}
	done      chan struct{}
	startErr  error // read only after done closes
	startedAt time.Time
	restarts  int
	lastExit  string
}

type Service struct {
	mu      sync.Mutex
	manager *proxy.Manager
	process map[string]*procEntry

	start func(context.Context, string, func()) error

	startGrace  time.Duration
	baseBackoff time.Duration
	maxBackoff  time.Duration
	healthyRun  time.Duration
}

func New(x *proxy.Manager) *Service {
	return &Service{
		manager:     x,
		process:     make(map[string]*procEntry),
		start:       x.Start,
		startGrace:  3 * time.Second,
		baseBackoff: 1 * time.Second,
		maxBackoff:  60 * time.Second,
		healthyRun:  30 * time.Second,
	}
}

func (x *Service) StartAuto(ctx context.Context) error {
	return x.startChains(ctx, x.manager.ListAuto)
}

func (x *Service) startChains(ctx context.Context, listFn func() ([]string, error)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	list, err := listFn()
	if err != nil {
		return err
	}

	// Overlap independent grace periods. Never hold the process lock while
	// waiting for a launch, process exit or restart delay.
	x.mu.Lock()
	pending := make([]*procEntry, len(list))
	for i, chain := range list {
		if x.process[chain] == nil {
			pending[i] = x.startLocked(ctx, chain)
		}
	}
	x.mu.Unlock()

	var errs []error
	for i, entry := range pending {
		if entry != nil {
			if err := entry.awaitStart(list[i]); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return errors.Join(errs...)
}

func (x *Service) StartOne(name string) error {
	x.mu.Lock()
	if x.process[name] != nil {
		x.mu.Unlock()
		return fmt.Errorf("xray: chain %s already started", name)
	}
	entry := x.startLocked(context.Background(), name)
	x.mu.Unlock()
	return entry.awaitStart(name)
}

func (x *Service) StopOne(name string) error {
	x.mu.Lock()
	entry := x.process[name]
	x.mu.Unlock()
	if entry == nil {
		return fmt.Errorf("%s not running", name)
	}
	entry.cancel()
	// The next start must be able to bind the same inbound port.
	<-entry.done
	logx.Infof("Xray stopped: %s", name)
	return nil
}

func (x *Service) StopAll() {
	x.mu.Lock()
	entries := make([]*procEntry, 0, len(x.process))
	for _, entry := range x.process {
		entry.cancel()
		entries = append(entries, entry)
	}
	x.mu.Unlock()
	for _, entry := range entries {
		<-entry.done
	}
}

func (x *Service) startLocked(parent context.Context, name string) *procEntry {
	ctx, cancel := context.WithCancel(parent)
	entry := &procEntry{cancel: cancel, ready: make(chan struct{}), done: make(chan struct{}), startedAt: time.Now()}
	x.process[name] = entry
	go x.supervise(ctx, name, entry)
	return entry
}

func (e *procEntry) awaitStart(name string) error {
	select {
	case <-e.ready:
		logx.Infof("Xray (%s) started successfully", name)
		return nil
	case <-e.done:
		if e.startErr != nil {
			return fmt.Errorf("xray exited (%s): %w", name, e.startErr)
		}
		return fmt.Errorf("xray (%s) stopped during startup", name)
	}
}

func (x *Service) supervise(ctx context.Context, name string, entry *procEntry) {
	defer close(entry.done)
	defer func() {
		entry.cancel()
		x.mu.Lock()
		delete(x.process, name)
		x.mu.Unlock()
	}()
	defer logx.Recover("xray supervisor " + name)
	backoff := x.baseBackoff
	first := true
	for ctx.Err() == nil {
		var grace *time.Timer
		runStart := time.Now()
		err := x.start(ctx, name, func() {
			// A slow config check is not evidence that Xray is running.
			runStart = time.Now()
			x.mu.Lock()
			entry.startedAt = runStart
			x.mu.Unlock()
			if first {
				grace = time.AfterFunc(x.startGrace, func() {
					if ctx.Err() == nil {
						close(entry.ready)
					}
				})
			}
		})
		ran := time.Since(runStart)
		if first {
			if grace == nil || grace.Stop() || ctx.Err() != nil {
				entry.startErr = err
				return
			}
			first = false
		}
		if ctx.Err() != nil {
			return
		}

		x.mu.Lock()
		entry.restarts++
		entry.lastExit = exitText(err)
		restarts := entry.restarts
		x.mu.Unlock()
		if ran >= x.healthyRun {
			backoff = x.baseBackoff
		}

		logx.Warnf("Xray (%s) exited after %s (%v); restart #%d in %s",
			name, ran.Round(time.Second), err, restarts, backoff)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, x.maxBackoff)
	}
}

func exitText(err error) string {
	if err == nil {
		return "exited cleanly"
	}
	return err.Error()
}

func (e *procEntry) running() bool {
	select {
	case <-e.ready:
		return true
	default:
		return false
	}
}

func (x *Service) IsRunning(name string) bool {
	x.mu.Lock()
	defer x.mu.Unlock()
	entry := x.process[name]
	return entry != nil && entry.running()
}

type ChainRuntime struct {
	Running  bool
	Restarts int
	LastExit string
	Uptime   time.Duration
}

func (x *Service) Runtimes() map[string]ChainRuntime {
	x.mu.Lock()
	defer x.mu.Unlock()
	now := time.Now()
	out := make(map[string]ChainRuntime, len(x.process))
	for name, e := range x.process {
		out[name] = ChainRuntime{
			Running:  e.running(),
			Restarts: e.restarts,
			LastExit: e.lastExit,
			Uptime:   now.Sub(e.startedAt),
		}
	}
	return out
}

func (x *Service) ListInfo() (map[string]proxy.ChainInfo, error) {
	return x.manager.Infos()
}

func (x *Service) GetInfo(name string) (proxy.ChainInfo, error) {
	return x.manager.Get(name)
}

func (x *Service) Create(link string, autoRun bool) (string, error) {
	return x.manager.Create(link, autoRun)
}

func (x *Service) Update(name, link string) error {
	return x.manager.Update(name, link)
}

func (x *Service) Delete(name string) error {
	return x.manager.Delete(name)
}

func (x *Service) SetAutorun(name string, autoRun bool) error {
	return x.manager.SetAutoRun(name, autoRun)
}

func (x *Service) IsChain(name string) bool {
	return x.manager.IsChain(name)
}

func (x *Service) Test(name string) (string, error) {
	return x.manager.Test(name)
}
