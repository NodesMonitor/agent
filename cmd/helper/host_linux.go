package main

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/NodesMonitor/agent/cmd/internal/host"
	pb "github.com/NodesMonitor/monitoring/gen/agent/v1"
	"golang.org/x/sys/unix"
)

func read(path string) string {
	data, _ := os.ReadFile(path)
	return strings.TrimSpace(string(data))
}

func system() *pb.SystemInfo {
	s := &pb.SystemInfo{Architecture: runtime.GOARCH, Kernel: host.Label(read("/proc/sys/kernel/osrelease"), 256)}
	for _, line := range strings.Split(read("/etc/os-release"), "\n") {
		if v, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
			s.Os = host.Label(strings.Trim(v, "\"'"), 256)
		}
	}
	for _, line := range strings.Split(read("/proc/cpuinfo"), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "processor":
			s.LogicalCpus++
		case "model name", "Hardware", "Processor":
			if s.CpuModel == "" {
				s.CpuModel = host.Label(strings.TrimSpace(v), 256)
			}
		}
	}
	if s.CpuModel == "" {
		s.CpuModel = host.Label(strings.TrimRight(read("/proc/device-tree/model"), "\x00"), 256)
	}
	return s
}

func defaults(v4, v6 string) map[string]bool {
	names := map[string]bool{}
	for _, line := range strings.Split(v4, "\n") {
		f := strings.Fields(line)
		if len(f) >= 8 && f[1] == "00000000" && f[7] == "00000000" {
			names[f[0]] = true
		}
	}
	for _, line := range strings.Split(v6, "\n") {
		f := strings.Fields(line)
		if len(f) >= 10 && f[0] == strings.Repeat("0", 32) && f[1] == "00" {
			names[f[9]] = true
		}
	}
	return names
}

func interfaces() []*pb.Interface {
	// Use a single layer: never add traffic of bridges, bonds or VLANs to their underlying devices.
	routes := defaults(read("/proc/net/route"), read("/proc/net/ipv6_route"))
	var physical, fallback []*pb.Interface
	for _, nic := range host.Network(read("/proc/net/dev")) {
		root := "/sys/class/net/" + nic.Name
		idx, err := strconv.ParseUint(read(root+"/ifindex"), 10, 32)
		if err != nil || idx == 0 {
			continue
		}
		nic.Index = uint32(idx)
		if _, err := os.Stat(root + "/device"); err == nil {
			physical = append(physical, nic)
		} else if routes[nic.Name] {
			fallback = append(fallback, nic)
		}
	}
	if len(physical) == 0 {
		physical = fallback
	}
	if len(physical) > 64 {
		return nil
	}
	return physical
}

func devices(stats string) []*pb.Device {
	var result []*pb.Device
	for _, line := range strings.Split(stats, "\n") {
		f := strings.Fields(line)
		if len(f) < 10 {
			continue
		}
		name := host.Label(f[2], 128)
		if name == "" || strings.Contains(name, "/") || strings.HasPrefix(name, "sr") {
			continue
		}
		// Whole hardware devices only, not partitions or stacked dm/md devices.
		if _, err := os.Stat("/sys/block/" + name + "/device"); err != nil {
			continue
		}
		if c := host.Pair(f, 5, 9, 512); c != nil {
			result = append(result, &pb.Device{Name: name, Io: c})
		}
		if len(result) == 64 {
			break
		}
	}
	return result
}

var unescape = strings.NewReplacer("\\040", " ", "\\134", "\\")

func mount(line string) (id, path, kind string) {
	left, right, ok := strings.Cut(line, " - ")
	f, source := strings.Fields(left), strings.Fields(right)
	if !ok || len(f) < 5 || len(source) < 2 || !strings.HasPrefix(source[1], "/dev/") {
		return
	}
	switch source[0] {
	case "ext2", "ext3", "ext4", "xfs", "btrfs", "vfat", "exfat", "f2fs", "ntfs3":
	default:
		return
	}
	if strings.Contains(f[4], "\\011") || strings.Contains(f[4], "\\012") {
		return
	}
	return f[2], host.Label(unescape.Replace(f[4]), 512), source[0]
}

func filesystem(path, kind string) *pb.Filesystem {
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{Flags: unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS})
	if err != nil {
		return nil
	}
	defer unix.Close(fd)
	var st unix.Statfs_t
	if unix.Fstatfs(fd, &st) != nil || st.Bsize <= 0 || st.Blocks == 0 || st.Bfree > st.Blocks || st.Bavail > st.Bfree {
		return nil
	}
	total, used, avail := st.Blocks*uint64(st.Bsize), (st.Blocks-st.Bfree)*uint64(st.Bsize), st.Bavail*uint64(st.Bsize)
	return &pb.Filesystem{Mount: path, Type: kind, TotalBytes: &total, UsedBytes: &used, AvailableBytes: &avail}
}

func disks() *pb.DiskSample {
	d := &pb.DiskSample{MeasuredUnixMs: time.Now().UnixMilli(), Devices: devices(read("/proc/diskstats"))}
	seen := map[string]bool{}
	for _, line := range strings.Split(read("/proc/self/mountinfo"), "\n") {
		id, path, kind := mount(line)
		if path == "" || seen[id] || seen[path] {
			continue
		}
		if fs := filesystem(path, kind); fs != nil {
			seen[id], seen[path] = true, true
			d.Filesystems = append(d.Filesystems, fs)
			if len(d.Filesystems) == 64 {
				break
			}
		}
	}
	return d
}
