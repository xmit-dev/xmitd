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

// CompressionPool limits concurrent compression operations globally.
var CompressionPool = make(chan struct{}, Workers*2)

// AcquireCompression acquires a slot in the compression pool.
func AcquireCompression() { CompressionPool <- struct{}{} }

// ReleaseCompression releases a slot in the compression pool.
func ReleaseCompression() { <-CompressionPool }
