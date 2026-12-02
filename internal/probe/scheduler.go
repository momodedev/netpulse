package probe

import (
	"context"
	"math/rand"
	"sync"
	"sync/atomic"
	"time"

	"github.com/netpulse/netpulse-win/internal/domain"
)

const (
	defaultStartJitterFraction = 0.10
	maxInitialStartJitter      = 5 * time.Second
)

// Job pairs a Probe with its cadence, execution deadline, and start jitter ratio.
type Job struct {
	Probe       Probe
	Interval    time.Duration
	Timeout     time.Duration
	JitterRatio float64
	RunOnStart  bool
}

// Sink receives observations produced by scheduled probes.
type Sink func(obs domain.Observation)

// ErrorHandler observes non-fatal probe execution errors for logging/metrics.
type ErrorHandler func(probeName string, err error)

// Scheduler manages goroutines for each probe family with jittered starts,
// deadlines, context cancellation, and per-probe single-flight protection.
type Scheduler struct {
	clock   Clock
	rng     *rand.Rand
	rngMu   sync.Mutex
	sink    Sink
	onError ErrorHandler
	jobs    []Job

	started atomic.Bool
	wg      sync.WaitGroup
}

// NewScheduler creates a Scheduler with injectable Clock and deterministic RNG seed.
func NewScheduler(clock Clock, seed int64, sink Sink, onError ErrorHandler, jobs ...Job) *Scheduler {
	if clock == nil {
		clock = RealClock{}
	}
	return &Scheduler{
		clock:   clock,
		rng:     rand.New(rand.NewSource(seed)),
		sink:    sink,
		onError: onError,
		jobs:    jobs,
	}
}

// Start launches one goroutine per probe job and returns immediately.
func (s *Scheduler) Start(ctx context.Context) {
	if s.started.Swap(true) {
		return
	}
	for _, job := range s.jobs {
		j := job
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.runLoop(ctx, j)
		}()
	}
}

// Started reports whether Start has been called.
func (s *Scheduler) Started() bool {
	return s.started.Load()
}

// Wait blocks until all probe goroutines exit or waitCtx expires.
func (s *Scheduler) Wait(waitCtx context.Context) error {
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-waitCtx.Done():
		return waitCtx.Err()
	}
}

func (s *Scheduler) runLoop(ctx context.Context, job Job) {
	if job.Probe == nil || job.Interval <= 0 {
		return
	}
	var running atomic.Bool

	execute := func() {
		// Single-flight protection: never overlap executions of a slow probe.
		if !running.CompareAndSwap(false, true) {
			return
		}
		defer running.Store(false)

		runCtx := ctx
		var cancel context.CancelFunc
		if job.Timeout > 0 {
			runCtx, cancel = context.WithTimeout(ctx, job.Timeout)
			defer cancel()
		}
		observations, err := job.Probe.Run(runCtx)
		if err != nil && s.onError != nil && ctx.Err() == nil {
			s.onError(job.Probe.Name(), err)
		}
		if s.sink != nil {
			for _, obs := range observations {
				if obs.ProbeName == "" {
					obs.ProbeName = job.Probe.Name()
				}
				s.sink(obs)
			}
		}
	}

	// Jittered initial delay to avoid thundering-herd probe synchronization.
	jitterRatio := job.JitterRatio
	if jitterRatio < 0 {
		jitterRatio = 0
	}
	if jitterRatio == 0 && !job.RunOnStart {
		jitterRatio = defaultStartJitterFraction
	}

	if job.RunOnStart {
		initialJitter := s.computeInitialJitter(job.Interval, jitterRatio)
		if initialJitter > 0 {
			if !s.sleep(ctx, initialJitter) {
				return
			}
		}
		execute()
	}

	for {
		delay := s.jitteredInterval(job.Interval, jitterRatio)
		if !s.sleep(ctx, delay) {
			return
		}
		execute()
	}
}

func (s *Scheduler) computeInitialJitter(interval time.Duration, ratio float64) time.Duration {
	if ratio <= 0 || interval <= 0 {
		return 0
	}
	s.rngMu.Lock()
	f := s.rng.Float64()
	s.rngMu.Unlock()
	maxDelay := time.Duration(float64(interval) * ratio)
	if maxDelay <= 0 {
		return 0
	}
	if maxDelay > maxInitialStartJitter {
		maxDelay = maxInitialStartJitter
	}
	return time.Duration(f * float64(maxDelay))
}

func (s *Scheduler) jitteredInterval(interval time.Duration, ratio float64) time.Duration {
	if ratio <= 0 {
		return interval
	}
	s.rngMu.Lock()
	// Uniform in [-ratio, +ratio].
	delta := (s.rng.Float64()*2.0 - 1.0) * ratio
	s.rngMu.Unlock()
	d := time.Duration(float64(interval) * (1.0 + delta))
	if d <= 0 {
		return interval
	}
	return d
}

func (s *Scheduler) sleep(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := s.clock.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C():
		return true
	}
}
