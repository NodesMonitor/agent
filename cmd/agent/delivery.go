package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"time"

	"github.com/NodesMonitor/agent/cmd/internal/spool"
	pb "github.com/NodesMonitor/monitoring/gen/agent/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const (
	cadence     = 30 * time.Second
	sendTimeout = 10 * time.Second
	batchSize   = 16
)

type channel struct {
	client pb.TelemetryClient
	key    string
	stream pb.Telemetry_ConnectClient
	cancel context.CancelFunc
}

func (c *channel) close() {
	if c.cancel != nil {
		c.cancel()
	}
	c.stream = nil
}

func (c *channel) exchange(s *pb.Sample) error {
	reused := c.stream != nil
	deadline := time.Now().Add(sendTimeout)
	err := c.attempt(s, sendTimeout)
	// A stream may have closed while idle (e.g. a receiver restart).
	// Retry only a fresh packet under the original timeout and identity.
	if reused && !s.Historical && (errors.Is(err, io.EOF) || status.Code(err) == codes.Unavailable) {
		if left := time.Until(deadline); left > time.Second {
			return c.attempt(s, left)
		}
	}
	return err
}

// Bound opening, sending and waiting for the matching durable receipt together.
func (c *channel) attempt(s *pb.Sample, timeout time.Duration) (err error) {
	opening := c.stream == nil
	var ctx context.Context
	if opening {
		ctx, c.cancel = context.WithCancel(metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer "+c.key))
	}
	timer := time.AfterFunc(timeout, c.cancel)
	defer func() {
		if !timer.Stop() || err != nil {
			c.close()
		}
	}()
	if opening {
		c.stream, err = c.client.Connect(ctx, grpc.WaitForReady(true))
		if err != nil {
			return err
		}
	}
	if err = c.stream.Send(s); err != nil {
		return err
	}
	ack, err := c.stream.Recv()
	if err != nil {
		return err
	}
	if ack.GetSequence() != s.Sequence || ack.GetSessionId() != s.SessionId {
		return errors.New("receipt identity mismatch")
	}
	if !s.Historical && !ack.Duplicate && s.UpdateArch != "" {
		acknowledgeUpdate(s, ack, query)
	}
	if opening {
		log.Printf("telemetry accepted, agent=%s helper=%s", version, s.HelperVersion)
	}
	return nil
}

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

type delivery struct {
	dir      string
	queue    *spool.Queue
	exchange func(*pb.Sample) error
}

// Queue statistics describe the backlog immediately before this measurement.
// If storage fails, still try the live channel and retry opening storage next tick.
func (d *delivery) fresh(s *pb.Sample) error {
	var err error
	if d.queue == nil {
		d.queue, err = spool.Open(d.dir, s.NodeId, spool.Limit)
	}
	a := s.AgentUsage
	a.BufferWritable = new(true)
	var id uint64
	if err == nil {
		st := d.queue.Stats()
		a.BufferBytes, a.BufferLimitBytes = &st.Bytes, &st.Limit
		a.BufferSamples, a.DroppedSamples = &st.Samples, &st.Dropped
		id, err = d.queue.Append(s)
	}
	if err != nil {
		d.queue = nil
		a.BufferWritable = new(false)
		log.Print("telemetry buffer unavailable")
	}
	if err = d.exchange(s); err != nil {
		return err
	}
	if d.queue != nil {
		if err := d.queue.Ack(id); err != nil {
			d.queue = nil
			return err
		}
	}
	return nil
}

// A partially sent batch remains on disk. A duplicate receipt is just as
// conclusive as the original one when the previous connection lost its ACK.
func (d *delivery) batch(next time.Time) (int, error) {
	sent := 0
	for d.queue != nil && sent < batchSize && time.Until(next) > sendTimeout+time.Second {
		s, id, err := d.queue.Oldest()
		if err != nil {
			d.queue = nil
			return sent, err
		}
		if s == nil {
			break
		}
		if err = d.exchange(s); err != nil {
			if status.Code(err) == codes.InvalidArgument {
				// Do not block subsequent samples on a permanently rejected packet.
				if e := d.queue.DropOldest(); e != nil {
					d.queue = nil
					return sent, e
				}
			}
			return sent, err
		}
		if err = d.queue.Ack(id); err != nil {
			d.queue = nil
			return sent, err
		}
		sent++
	}
	return sent, nil
}

func (d *delivery) deliver(s *pb.Sample, next time.Time) error {
	if err := d.fresh(s); err != nil {
		return err
	}
	for d.queue != nil && d.queue.Stats().Samples > 0 {
		n, err := d.batch(next)
		if err != nil {
			return err
		}
		if n < batchSize || d.queue.Stats().Samples == 0 {
			break
		}
		time.Sleep(time.Second)
	}
	return nil
}

func run(client pb.TelemetryClient, cfg config) {
	var session [16]byte
	rand.Read(session[:])
	id := fmt.Sprintf("%x", session)
	transport := channel{client: client, key: cfg.Key}
	defer transport.close()
	d := delivery{dir: "/queue", exchange: transport.exchange}
	var resources collector
	previous, _ := readCPU("/host")
	time.Sleep(time.Second)
	// The sampling clock and session survive network and server failures.
	for seq := uint64(1); ; seq++ {
		started := time.Now()
		next := started.Add(cadence)
		sample := collect("/host", &previous)
		sample.NodeId, sample.SessionId, sample.Sequence = cfg.Node, id, seq
		sample.AgentVersion = version
		if transport.stream == nil {
			resources.system = nil
		}
		resources.update(sample, started)
		if err := d.deliver(sample, next); err != nil {
			log.Printf("telemetry delivery interrupted: %s", status.Code(err))
		}
		time.Sleep(time.Until(next))
	}
}
