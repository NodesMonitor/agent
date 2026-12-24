//go:build !linux

package collector

import "time"

func processTime() *time.Duration { return nil }
