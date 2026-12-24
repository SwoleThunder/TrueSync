package engine

import (
	"context"
	"runtime"
	"sync"
)

// Task is a unit of work for the pool.
type Task func()

// Pool manages a reusable set of worker goroutines.
type Pool struct {
	tasks     chan Task
	workerWG  sync.WaitGroup
	taskWG    sync.WaitGroup
	count     int
	closeOnce sync.Once
}

// NewPool creates a new worker pool. If maxWorkers <= 0, it uses NumCPU.
func NewPool(maxWorkers int) *Pool {
	if maxWorkers <= 0 {
		maxWorkers = runtime.NumCPU()
	}
	return &Pool{
		tasks: make(chan Task, maxWorkers*2),
		count: maxWorkers,
	}
}

// Start launches the worker goroutines.
func (p *Pool) Start(ctx context.Context) {
	for i := 0; i < p.count; i++ {
		p.workerWG.Add(1)
		go func() {
			defer p.workerWG.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case task, ok := <-p.tasks:
					if !ok {
						return
					}
					func() {
						defer p.taskWG.Done()
						task()
					}()
				}
			}
		}()
	}
}

// Submit adds a task to the pool and tracks it as pending.
func (p *Pool) Submit(task Task) {
	p.taskWG.Add(1)
	p.tasks <- task
}

// Wait blocks until all submitted tasks finish without closing the pool.
func (p *Pool) Wait() {
	p.taskWG.Wait()
}

// Close shuts down the task channel and waits for worker goroutines to exit.
func (p *Pool) Close() {
	p.closeOnce.Do(func() {
		close(p.tasks)
	})
	p.workerWG.Wait()
}
