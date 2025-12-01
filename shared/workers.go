package shared

import "runtime"

// Workers is the number of parallel workers to use for CPU-bound tasks.
// It caps at 8 to avoid excessive parallelism.
var Workers = func() int {
	n := runtime.GOMAXPROCS(0)
	if n > 8 {
		return 8
	}
	return n
}()
