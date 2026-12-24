package collector

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/NodesMonitor/agent/cmd/internal/host"
	pb "github.com/NodesMonitor/monitoring/gen/agent/v1"
	"google.golang.org/protobuf/proto"
)

type readings struct {
	at     time.Time
	values map[string]*pb.Counters
}

// Replace the whole baseline so a removed device cannot keep contributing.
func (r *readings) advance(now time.Time, current map[string]*pb.Counters) {
	elapsed := now.Sub(r.at).Milliseconds()
	for id, next := range current {
		prev := r.values[id]
		if elapsed <= 0 || prev == nil || next == nil || next.GetInputBytes() < prev.GetInputBytes() || next.GetOutputBytes() < prev.GetOutputBytes() {
			continue
		}
		in, out, ms := next.GetInputBytes()-prev.GetInputBytes(), next.GetOutputBytes()-prev.GetOutputBytes(), uint64(elapsed)
		next.InputDeltaBytes, next.OutputDeltaBytes, next.ElapsedMs = &in, &out, &ms
	}
	r.at, r.values = now, current
}

type Collector struct {
	root                    string
	previous                cpuTime
	query                   func(string, any) bool
	system                  *pb.SystemInfo
	network, disks, process readings
	cpu                     *time.Duration
}

func New(root string, query func(string, any) bool) *Collector {
	previous, _ := readCPU(root)
	return &Collector{root: root, previous: previous, query: query}
}

// Sample resends inventory after a reconnect, without resetting counter baselines.
func (c *Collector) Sample(now time.Time, reconnect bool) *pb.Sample {
	s := collect(c.root, &c.previous)
	if reconnect {
		c.system = nil
	}
	var status host.Status
	if c.query("status", &status) {
		s.HelperVersion = status.Version
		s.UpdateArch, s.UpdateResult = status.UpdateArch, status.UpdateResult
		s.LoadAverage = status.Load
		s.Interfaces = status.Interfaces
		if !proto.Equal(status.System, c.system) {
			s.System = status.System
			c.system = status.System
		}
	}
	network := map[string]*pb.Counters{}
	for _, v := range s.Interfaces {
		network[fmt.Sprintf("%d:%s", v.Index, v.Name)] = v.Traffic
	}
	c.network.advance(time.Now(), network)
	if c.diskDue(now) {
		d := &pb.DiskSample{}
		if !c.query("disks", d) {
			d = &pb.DiskSample{MeasuredUnixMs: now.UnixMilli()}
		}
		disks := map[string]*pb.Counters{}
		for _, v := range d.Devices {
			disks[v.Name] = v.Io
		}
		c.disks.advance(now, disks)
		s.Disks = d
	}
	s.AgentUsage = c.usage(time.Now())
	return s
}

func (c *Collector) diskDue(now time.Time) bool {
	// Allow scheduling jitter between two 30 second timer ticks.
	return c.disks.at.IsZero() || now.Sub(c.disks.at) >= 59*time.Second
}

func (c *Collector) usage(now time.Time) *pb.AgentUsage {
	usage := &pb.AgentUsage{}
	if data, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if fields := strings.Fields(line); len(fields) == 3 && fields[0] == "VmRSS:" && fields[2] == "kB" {
				if kb, err := strconv.ParseUint(fields[1], 10, 53); err == nil {
					rss := kb * 1024
					usage.RssBytes = &rss
				}
			}
		}
	}
	cpu := processTime()
	if cpu != nil && c.cpu != nil && now.After(c.process.at) && *cpu >= *c.cpu {
		percent := 100 * float64(*cpu-*c.cpu) / float64(now.Sub(c.process.at))
		usage.CpuPercent = &percent
	}
	c.cpu = cpu
	// The default deployment has one isolated Docker interface.
	own := map[string]*pb.Counters{}
	if data, err := os.ReadFile("/proc/net/dev"); err == nil {
		if nics := host.Network(string(data)); len(nics) == 1 {
			usage.Traffic = nics[0].Traffic
			own[nics[0].Name] = usage.Traffic
		}
	}
	c.process.advance(now, own)
	return usage
}
