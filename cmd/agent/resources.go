package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/NodesMonitor/agent/cmd/internal/host"
	pb "github.com/NodesMonitor/monitoring/gen/agent/v1"
	"google.golang.org/protobuf/proto"
)

func query(command string, result any) bool {
	conn, err := net.DialTimeout("unix", "/run/nodemonitor/helper.sock", time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err = fmt.Fprintln(conn, command); err != nil {
		return false
	}
	return json.NewDecoder(io.LimitReader(conn, 256<<10)).Decode(result) == nil
}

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

type collector struct {
	system                  *pb.SystemInfo
	network, disks, process readings
	cpu                     *time.Duration
}

func (c *collector) update(s *pb.Sample, now time.Time) {
	var status host.Status
	if query("status", &status) {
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
		if !query("disks", d) {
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
}

func (c *collector) diskDue(now time.Time) bool {
	// Allow scheduling jitter between two 30 second timer ticks.
	return c.disks.at.IsZero() || now.Sub(c.disks.at) >= 59*time.Second
}

func (c *collector) usage(now time.Time) *pb.AgentUsage {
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
