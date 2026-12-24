package collector

import (
	"os"
	"testing"
)

func TestCollect(t *testing.T) {
	dir := t.TempDir()
	prev := cpuTime{100, 60}
	if s := collect(dir, &prev); s.CpuPercent != nil || s.UptimeSeconds != nil || s.RamUsedBytes != nil {
		t.Fatal("missing values")
	}
	for k, v := range map[string]string{"stat": "cpu  65 0 0 135 0 0 0 0 0 0\n", "meminfo": "MemTotal: 1024 kB\nMemAvailable: 600 kB\n", "uptime": "120.64 1.00"} {
		if err := os.WriteFile(dir+"/"+k, []byte(v), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s := collect(dir, &prev)
	if s.GetCpuPercent() != 25 || s.GetRamUsedBytes() != 424*1024 || s.GetRamTotalBytes() != 1048576 || s.GetUptimeSeconds() != 120 {
		t.Fatalf("%v", s)
	}
	if utilization(prev, cpuTime{1, 1}) != nil {
		t.Fatal("counter reset")
	}
}
