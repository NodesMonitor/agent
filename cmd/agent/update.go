package main

import (
	"encoding/json"

	pb "github.com/NodesMonitor/monitoring/gen/agent/v1"
)

func acknowledgeUpdate(s *pb.Sample, ack *pb.Receipt, call func(string, any) bool) {
	var accepted bool
	if result := s.UpdateResult; result != nil && (result.Stage == "applying" || result.Stage == "verifying") {
		data, _ := json.Marshal([]string{s.NodeId, result.Id, s.AgentVersion, s.HelperVersion})
		call("confirm "+string(data), &accepted)
	}
	if j := ack.UpdateJob; j != nil && j.NodeId == s.NodeId && j.Id != "" && (j.Component == "agent" || j.Component == "helper") && s.UpdateResult.GetId() != j.Id {
		data, _ := json.Marshal(j)
		call("update "+string(data), &accepted)
	}
}
