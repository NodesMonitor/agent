//go:build !linux

package main

import "time"

func processTime() *time.Duration { return nil }
