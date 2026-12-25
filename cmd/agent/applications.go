package main

import (
	"context"
	"encoding/json"
	"time"

	pb "github.com/NodesMonitor/monitoring/gen/agent/v1"
	common "github.com/NodesMonitor/monitoring/gen/common/v1"
	"google.golang.org/grpc/metadata"
)

func applications(client pb.TelemetryClient, cfg config) {
	for {
		delay := 8 * time.Second
		var r common.ApplicationReport
		if query("application", &r) && r.PackageId != "" {
			r.NodeId = cfg.Node
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+cfg.Key)
			cmd, err := client.ExchangeApplication(ctx, &r)
			cancel()
			if err == nil {
				if len(cmd.Specification) > 0 {
					data, _ := json.Marshal(cmd)
					var accepted bool
					query("application "+string(data), &accepted)
					delay = time.Second
				} else if r.Stage != "" && r.Stage != "failed" && r.Stage != "succeeded" && r.Stage != "ready" {
					delay = time.Second
				}
			}
		}
		time.Sleep(delay)
	}
}
