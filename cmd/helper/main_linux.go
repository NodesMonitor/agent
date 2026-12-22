package main

import (
	"bufio"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"log"
	"net"
	"os"
	"time"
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
	cmd, err := bufio.NewReader(io.LimitReader(c, 32)).ReadString('\n')
	if err == nil && cmd == "status\n" {
		fmt.Fprintln(c, `{"version":"0.1.0","status":"ready"}`)
	}
}

func main() {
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
