package collector

import (
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	pb "github.com/NodesMonitor/monitoring/gen/agent/v1"
)

type cpuTime struct{ total, idle uint64 }

func readCPU(root string) (cpuTime, error) {
	file, err := os.Open(root + "/stat")
	if err != nil {
		return cpuTime{}, err
	}
	defer file.Close()
	var user, nice, system, idle, wait, irq, soft, steal uint64
	_, err = fmt.Fscanf(file, "cpu %d %d %d %d %d %d %d %d", &user, &nice, &system, &idle, &wait, &irq, &soft, &steal)
	return cpuTime{user + nice + system + idle + wait + irq + soft + steal, idle + wait}, err
}

func utilization(prev, next cpuTime) *float64 {
	if prev.total == 0 || next.total <= prev.total || next.idle < prev.idle {
		return nil
	}
	total, idle := next.total-prev.total, next.idle-prev.idle
	if idle > total {
		return nil
	}
	value := 100 * float64(total-idle) / float64(total)
	return &value
}

func collect(root string, previous *cpuTime) *pb.Sample {
	s := &pb.Sample{MeasuredUnixMs: time.Now().UnixMilli()}
	if next, err := readCPU(root); err == nil {
		s.CpuPercent = utilization(*previous, next)
		*previous = next
	}
	if data, err := os.ReadFile(root + "/meminfo"); err == nil {
		var available, swapFree *uint64
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) != 3 || fields[2] != "kB" {
				continue
			}
			v, err := strconv.ParseUint(fields[1], 10, 53)
			if err != nil {
				continue
			}
			v *= 1024
			switch fields[0] {
			case "MemTotal:":
				s.RamTotalBytes = &v
			case "MemAvailable:":
				available = &v
			case "SwapTotal:":
				s.SwapTotalBytes = &v
			case "SwapFree:":
				swapFree = &v
			}
		}
		if swapFree != nil && s.SwapTotalBytes != nil && *swapFree <= *s.SwapTotalBytes {
			used := *s.SwapTotalBytes - *swapFree
			s.SwapUsedBytes = &used
		}
		if available != nil && s.RamTotalBytes != nil && *available <= *s.RamTotalBytes {
			used := *s.RamTotalBytes - *available
			s.RamUsedBytes = &used
		}
	}
	if data, err := os.ReadFile(root + "/uptime"); err == nil {
		var value float64
		if _, err := fmt.Sscan(string(data), &value); err == nil && value >= 0 && value < math.MaxInt64 {
			seconds := uint64(value)
			s.UptimeSeconds = &seconds
		}
	}
	return s
}
