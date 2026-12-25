package main

import (
	"bufio"
	"encoding/json"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"github.com/NodesMonitor/agent/applications/remnanode"
	"github.com/NodesMonitor/agent/cmd/internal/host"
	"github.com/NodesMonitor/agent/cmd/internal/updates"
	"golang.org/x/sys/unix"
)

const socket = "/run/nodemonitor/helper.sock"

func handle(c *net.UnixConn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	raw, err := c.SyscallConn()
	if err != nil {
		return
	}
	var peer *unix.Ucred
	err = raw.Control(func(fd uintptr) { peer, _ = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
	if err != nil || peer == nil || peer.Uid != 65532 {
		return
	}
	cmd, err := bufio.NewReader(io.LimitReader(c, 32768)).ReadString('\n')
	if err != nil {
		return
	}
	switch cmd {
	case "application\n":
		json.NewEncoder(c).Encode(remnanode.Status())
	case "status\n":
		status := host.Status{Version: host.Version, Status: "ready", System: system(), Load: host.Load(read("/proc/loadavg")), Interfaces: interfaces()}
		updates.UpdateStatus(&status)
		json.NewEncoder(c).Encode(status)
	case "disks\n":
		json.NewEncoder(c).Encode(disks())
	default:
		if body, ok := strings.CutPrefix(cmd, "application "); ok {
			json.NewEncoder(c).Encode(!updates.Active() && remnanode.Dispatch([]byte(body)))
		} else {
			json.NewEncoder(c).Encode(!remnanode.Active() && updates.Dispatch(strings.TrimSuffix(cmd, "\n")))
		}
	}
}

func main() {
	if len(os.Args) > 1 {
		var err error
		switch os.Args[1] {
		case "application-run", "application-recover":
			remnanode.Run(os.Args[1] == "application-recover")
		case "configure":
			err = updates.Configure()
		case "apply", "recover":
			err = updates.Run(os.Args[1] == "recover")
		default:
			os.Exit(2)
		}
		if err != nil {
			log.Fatal(err)
		}
		return
	}
	if err := os.Remove(socket); err != nil && !os.IsNotExist(err) {
		log.Fatal(err)
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		log.Fatal(err)
	}
	defer l.Close()
	if err = os.Chown(socket, -1, 65532); err != nil {
		log.Fatal(err)
	}
	if err = os.Chmod(socket, 0660); err != nil {
		log.Fatal(err)
	}
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			log.Fatal(err)
		}
		handle(c)
	}
}
