package collector

import (
	"testing"
	"time"

	"github.com/NodesMonitor/agent/cmd/internal/host"
	pb "github.com/NodesMonitor/monitoring/gen/agent/v1"
)

func TestInventoryAndDiskCadenceAcrossReconnect(t *testing.T) {
	start := time.Unix(1000, 0)
	c := New(t.TempDir(), func(cmd string, dst any) bool {
		if cmd == "status" {
			dst.(*host.Status).System = &pb.SystemInfo{}
			return true
		}
		return false
	})
	first := c.Sample(start, true)
	if first.System == nil || first.AgentUsage == nil || first.Disks == nil {
		t.Fatal(first)
	}
	second := c.Sample(start.Add(30*time.Second), false)
	if second.System != nil || second.Disks != nil {
		t.Fatal(second)
	}
	resumed := c.Sample(start.Add(time.Minute), true)
	if resumed.System == nil || resumed.Disks == nil || resumed.Disks.MeasuredUnixMs != start.Add(time.Minute).UnixMilli() {
		t.Fatal(resumed)
	}
}
