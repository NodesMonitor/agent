package collector

import (
	"os"
	"testing"
	"time"

	pb "github.com/NodesMonitor/monitoring/gen/agent/v1"
)

func TestSwap(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		data    string
		used    uint64
		missing bool
	}{
		{"SwapTotal: 0 kB\nSwapFree: 0 kB", 0, false},
		{"SwapTotal: 12 kB\nSwapFree: 4 kB", 8192, false},
		{"SwapTotal: 0 kB\nSwapFree: 1 kB", 0, true},
		{"SwapTotal: 1 kB", 0, true},
	} {
		if err := os.WriteFile(dir+"/meminfo", []byte(tc.data), 0600); err != nil {
			t.Fatal(err)
		}
		s := collect(dir, &cpuTime{})
		if (s.SwapUsedBytes == nil) != tc.missing || s.GetSwapUsedBytes() != tc.used {
			t.Fatal(s)
		}
	}
}

func TestCounterIntervals(t *testing.T) {
	start := time.Now()
	var c Collector
	advance := func(sec int, name string, in, out uint64) *pb.Counters {
		v := &pb.Counters{InputBytes: &in, OutputBytes: &out}
		c.network.advance(start.Add(time.Duration(sec)*time.Second), map[string]*pb.Counters{name: v})
		return v
	}
	if advance(0, "1", 10, 10).ElapsedMs != nil {
		t.Fatal("cold start")
	}
	if v := advance(33, "1", 43, 10); v.GetElapsedMs() != 33000 || v.GetInputDeltaBytes() != 33 || v.OutputDeltaBytes == nil || v.GetOutputDeltaBytes() != 0 {
		t.Fatal(v)
	}
	if advance(63, "1", 50, 0).ElapsedMs != nil || advance(93, "2", 55, 1).ElapsedMs != nil || advance(93, "2", 56, 2).ElapsedMs != nil {
		t.Fatal("reset")
	}
	if !c.diskDue(start) {
		t.Fatal("initial")
	}
	c.disks.advance(start, nil)
	if c.diskDue(start.Add(30*time.Second)) || !c.diskDue(start.Add(time.Minute)) {
		t.Fatal("disk cadence")
	}
}
