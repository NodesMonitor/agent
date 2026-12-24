package collector

import (
	"time"

	"golang.org/x/sys/unix"
)

func processTime() *time.Duration {
	var r unix.Rusage
	if unix.Getrusage(unix.RUSAGE_SELF, &r) != nil {
		return nil
	}
	total := time.Duration(r.Utime.Nano() + r.Stime.Nano())
	return &total
}
