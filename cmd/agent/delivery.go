package main

import (
	"crypto/rand"
	"fmt"
	"log"
	"time"

	"github.com/NodesMonitor/agent/cmd/internal/collector"
	"github.com/NodesMonitor/agent/cmd/internal/delivery"
	"github.com/NodesMonitor/agent/cmd/internal/transport"
	pb "github.com/NodesMonitor/monitoring/gen/agent/v1"
	"google.golang.org/grpc/status"
)

const cadence = 30 * time.Second

func run(client pb.TelemetryClient, cfg config) {
	var session [16]byte
	rand.Read(session[:])
	id := fmt.Sprintf("%x", session)
	stream := transport.New(client, cfg.Key, func(sample *pb.Sample, receipt *pb.Receipt) {
		acknowledgeUpdate(sample, receipt, query)
	})
	defer stream.Close()
	sender := delivery.New("/queue", transport.SendTimeout, stream.Exchange)
	resources := collector.New("/host", query)
	time.Sleep(time.Second)
	// The sampling clock and session survive network and server failures.
	for seq := uint64(1); ; seq++ {
		started := time.Now()
		next := started.Add(cadence)
		sample := resources.Sample(started, !stream.Connected())
		sample.NodeId, sample.SessionId, sample.Sequence = cfg.Node, id, seq
		sample.AgentVersion = version
		if err := sender.Deliver(sample, next); err != nil {
			log.Printf("telemetry delivery interrupted: %s", status.Code(err))
		}
		time.Sleep(time.Until(next))
	}
}
