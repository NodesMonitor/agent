package main

import (
	pb "github.com/NodesMonitor/monitoring/gen/agent/v1"
	common "github.com/NodesMonitor/monitoring/gen/common/v1"
	"strings"
	"testing"
)

func TestUpdateReceipt(t *testing.T) {
	var calls []string
	call := func(s string, _ any) bool { calls = append(calls, s); return true }
	s := &pb.Sample{NodeId: "local", AgentVersion: "0.4.0", HelperVersion: "0.3.1"}
	ack := &pb.Receipt{UpdateJob: &common.UpdateJob{Id: "job", NodeId: "another", Component: "agent"}}
	acknowledgeUpdate(s, ack, call)
	if len(calls) != 0 {
		t.Fatal("wrong node")
	}
	ack.UpdateJob.NodeId = "local"
	acknowledgeUpdate(s, ack, call)
	s.UpdateResult = &common.UpdateResult{Id: "job", Stage: "verifying"}
	acknowledgeUpdate(s, ack, call)
	if len(calls) != 2 || !strings.HasPrefix(calls[0], "update ") || calls[1] != `confirm ["local","job","0.4.0","0.3.1"]` {
		t.Fatal(calls)
	}
}
