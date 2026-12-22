package main

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	pb "github.com/NodesMonitor/monitoring/gen/agent/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func sample(session string, seq uint64) *pb.Sample {
	return &pb.Sample{SessionId: session, NodeId: "node", Sequence: seq, MeasuredUnixMs: 100 + int64(seq), AgentUsage: &pb.AgentUsage{}}
}
func TestReconnectAndPartialReplay(t *testing.T) {
	dir := t.TempDir()
	offline := errors.New("offline")
	d := delivery{dir: dir, exchange: func(*pb.Sample) error { return offline }}
	next := time.Now().Add(time.Minute)
	for i := 1; i <= 3; i++ {
		if d.deliver(sample("old", uint64(i)), next) != offline {
			t.Fatal("discarded failure")
		}
	}
	var seen []*pb.Sample
	d = delivery{dir: dir, exchange: func(s *pb.Sample) error {
		seen = append(seen, s)
		if len(seen) == 3 {
			return offline
		}
		return nil
	}}
	if d.deliver(sample("new", 1), next) != offline || len(seen) != 3 || seen[0].Historical || seen[0].AgentUsage.GetBufferSamples() != 3 || !seen[1].Historical || seen[1].Sequence != 1 || seen[1].SessionId != "old" || seen[2].Sequence != 2 {
		t.Fatal(seen)
	}
	if err := d.deliver(sample("new", 2), next); err != nil || len(seen) != 6 || seen[3].Historical || !seen[4].Historical || seen[4].SessionId != "old" || seen[4].Sequence != 2 || seen[5].Sequence != 3 || d.queue.Stats().Samples != 0 {
		t.Fatal(seen, err)
	}
}

func TestBatchBudget(t *testing.T) {
	d := delivery{dir: t.TempDir(), exchange: func(*pb.Sample) error { return status.Error(codes.Unavailable, "down") }}
	for i := 1; i <= batchSize+1; i++ {
		if d.fresh(sample("a", uint64(i))) == nil {
			t.Fatal("failure expected")
		}
	}
	d.exchange = func(*pb.Sample) error { return nil }
	if n, err := d.batch(time.Now().Add(time.Second)); n != 0 || err != nil {
		t.Fatal(n, err)
	}
	if n, err := d.batch(time.Now().Add(time.Minute)); n != batchSize || err != nil {
		t.Fatal(n, err)
	}
	d.exchange = func(*pb.Sample) error { return status.Error(codes.InvalidArgument, "invalid") }
	if _, err := d.batch(time.Now().Add(time.Minute)); err == nil || d.queue.Stats().Dropped != 1 || d.queue.Stats().Samples != 0 {
		t.Fatal(err)
	}
}

type replyStream struct {
	pb.Telemetry_ConnectClient
	ack *pb.Receipt
}

func (s replyStream) Send(*pb.Sample) error      { return nil }
func (s replyStream) Recv() (*pb.Receipt, error) { return s.ack, nil }

type closedStream struct{ replyStream }

func (closedStream) Send(*pb.Sample) error { return io.EOF }

type reconnectClient struct{ pb.TelemetryClient }

func (reconnectClient) Connect(context.Context, ...grpc.CallOption) (pb.Telemetry_ConnectClient, error) {
	return replyStream{ack: &pb.Receipt{SessionId: "a", Sequence: 1, Duplicate: true}}, nil
}
func TestClosedStreamRetriesOnlyFreshPackets(t *testing.T) {
	for _, historical := range []bool{false, true} {
		c := channel{client: reconnectClient{}, stream: closedStream{}, cancel: func() {}}
		s := sample("a", 1)
		s.Historical = historical
		err := c.exchange(s)
		c.close()
		if historical && err != io.EOF || !historical && err != nil {
			t.Fatal(err)
		}
	}
}

func TestReceiptIdentity(t *testing.T) {
	for _, ack := range []*pb.Receipt{{Sequence: 1, SessionId: "wrong"}, {Sequence: 2, SessionId: "a"}, {Sequence: 1, SessionId: "a", Duplicate: true}} {
		c := channel{stream: replyStream{ack: ack}, cancel: func() {}}
		err := c.exchange(sample("a", 1))
		if (err == nil) != ack.Duplicate {
			t.Fatal(ack, err)
		}
	}
}
func TestDiskFailureStillSendsFresh(t *testing.T) {
	sent := false
	d := delivery{dir: t.TempDir() + "/missing", exchange: func(s *pb.Sample) error {
		sent = true
		if s.Historical || s.AgentUsage.GetBufferWritable() || s.AgentUsage.BufferWritable == nil {
			t.Fatal(s)
		}
		return nil
	}}
	if err := d.deliver(sample("a", 1), time.Now()); err != nil || !sent {
		t.Fatal(err)
	}
}
