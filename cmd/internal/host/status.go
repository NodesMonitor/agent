// Package host contains the read-only local status protocol and Linux parsers.
package host

import (
	"math"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	pb "github.com/NodesMonitor/monitoring/gen/agent/v1"
	common "github.com/NodesMonitor/monitoring/gen/common/v1"
)

var Version = "0.5.0"

type Status struct {
	UpdateArch   string
	UpdateResult *common.UpdateResult
	Version      string
	Status       string
	System       *pb.SystemInfo
	Load         []float64
	Interfaces   []*pb.Interface
}

func Label(s string, max int) string {
	if !utf8.ValidString(s) || len(s) > max || strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return ""
	}
	return s
}

func Load(data string) []float64 {
	fields := strings.Fields(data)
	if len(fields) < 3 {
		return nil
	}
	values := make([]float64, 3)
	for i := range values {
		n, err := strconv.ParseFloat(fields[i], 64)
		if err != nil || !(n >= 0 && n <= math.MaxFloat64) {
			return nil
		}
		values[i] = n
	}
	return values
}

func Pair(fields []string, input, output int, unit uint64) *pb.Counters {
	if len(fields) <= max(input, output) {
		return nil
	}
	a, errA := strconv.ParseUint(fields[input], 10, 64)
	b, errB := strconv.ParseUint(fields[output], 10, 64)
	if errA != nil || errB != nil || a > math.MaxUint64/unit || b > math.MaxUint64/unit {
		return nil
	}
	a *= unit
	b *= unit
	return &pb.Counters{InputBytes: &a, OutputBytes: &b}
}

func Network(data string) []*pb.Interface {
	var result []*pb.Interface
	for _, line := range strings.Split(data, "\n") {
		name, rest, ok := strings.Cut(line, ":")
		name = Label(strings.TrimSpace(name), 64)
		if !ok || name == "" || name == "lo" || strings.Contains(name, "/") || name == ".." || name == "." {
			continue
		}
		if counters := Pair(strings.Fields(rest), 0, 8, 1); counters != nil {
			result = append(result, &pb.Interface{Name: name, Traffic: counters})
		}
	}
	return result
}
