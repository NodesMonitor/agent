package transport

import (
	"context"
	"io"
	"testing"

	pb "github.com/NodesMonitor/monitoring/gen/agent/v1"
	"google.golang.org/grpc"
)

func sample(session string, seq uint64) *pb.Sample {
	return &pb.Sample{SessionId: session, Sequence: seq}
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
		c := Channel{client: reconnectClient{}, stream: closedStream{}, cancel: func() {}}
		s := sample("a", 1)
		s.Historical = historical
		err := c.Exchange(s)
		c.Close()
		if historical && err != io.EOF || !historical && err != nil {
			t.Fatal(err)
		}
	}
}

func TestReceiptIdentity(t *testing.T) {
	for _, ack := range []*pb.Receipt{{Sequence: 1, SessionId: "wrong"}, {Sequence: 2, SessionId: "a"}, {Sequence: 1, SessionId: "a", Duplicate: true}} {
		c := Channel{stream: replyStream{ack: ack}, cancel: func() {}}
		err := c.Exchange(sample("a", 1))
		if (err == nil) != ack.Duplicate {
			t.Fatal(ack, err)
		}
	}
}

func TestFreshReceiptCallback(t *testing.T) {
	for _, tc := range []struct {
		historical, duplicate bool
		arch                  string
		want                  int
	}{
		{false, false, "amd64", 1}, {true, false, "amd64", 0}, {false, true, "amd64", 0}, {false, false, "", 0},
	} {
		calls := 0
		s := sample("a", 1)
		s.Historical, s.UpdateArch = tc.historical, tc.arch
		ack := &pb.Receipt{SessionId: s.SessionId, Sequence: s.Sequence, Duplicate: tc.duplicate}
		c := Channel{stream: replyStream{ack: ack}, cancel: func() {}, onReceipt: func(in *pb.Sample, out *pb.Receipt) {
			if in != s || out != ack {
				t.Fatal("wrong receipt")
			}
			calls++
		}}
		if err := c.Exchange(s); err != nil || calls != tc.want {
			t.Fatal(tc, calls, err)
		}
		c.Close()
	}
}
