package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"time"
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
