package workerpool

import "context"

// Pool runs submitted functions on a bounded set of workers.
type Pool interface {
	// Add waits for f to finish and returns its error.
	Execute(ctx context.Context, f func() error) error
	// Submit enqueues f and returns once a worker has accepted it. It does not
	// wait for f to finish, so callers must coordinate completion themselves.
	Add(ctx context.Context, f func() error) error
}

type task struct {
	fn      func() error
	errChan chan error
}

func New(ctx context.Context, numWorkers int) *workerPool {
	tasks := make(chan task, numWorkers)

	for range numWorkers {
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case t := <-tasks:
					if err := t.fn(); err != nil {
						select {
						case t.errChan <- err:
						case <-ctx.Done():
						}
					}

					close(t.errChan)
				}
			}
		}()
	}

	return &workerPool{tasks: tasks}
}

type workerPool struct {
	tasks chan task
}

func (p *workerPool) Execute(ctx context.Context, f func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	t := task{fn: f, errChan: make(chan error, 1)}

	select {
	case <-ctx.Done():
		return ctx.Err()
	case p.tasks <- t:
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err, ok := <-t.errChan:
			if !ok {
				return nil
			}
			return err
		}
	}
}

func (p *workerPool) Add(ctx context.Context, f func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	t := task{fn: f, errChan: make(chan error, 1)}

	select {
	case <-ctx.Done():
		return ctx.Err()
	case p.tasks <- t:
		return nil
	}
}
