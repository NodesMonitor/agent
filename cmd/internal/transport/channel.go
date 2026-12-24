package transport

import (
	"context"
	"errors"
	"io"
	"log"
	"time"

	pb "github.com/NodesMonitor/monitoring/gen/agent/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const SendTimeout = 10 * time.Second

// Channel is owned by a single delivery loop. The callback runs only for a
// fresh first receipt with update support, never for replays or duplicates.
type Channel struct {
	onReceipt func(*pb.Sample, *pb.Receipt)
	client    pb.TelemetryClient
	key       string
	stream    pb.Telemetry_ConnectClient
	cancel    context.CancelFunc
}

func New(client pb.TelemetryClient, key string, onReceipt func(*pb.Sample, *pb.Receipt)) *Channel {
	return &Channel{client: client, key: key, onReceipt: onReceipt}
}

func (c *Channel) Connected() bool { return c.stream != nil }

func (c *Channel) Close() {
	if c.cancel != nil {
		c.cancel()
	}
	c.stream = nil
}

func (c *Channel) Exchange(s *pb.Sample) error {
	reused := c.stream != nil
	deadline := time.Now().Add(SendTimeout)
	err := c.attempt(s, SendTimeout)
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
func (c *Channel) attempt(s *pb.Sample, timeout time.Duration) (err error) {
	opening := c.stream == nil
	var ctx context.Context
	if opening {
		ctx, c.cancel = context.WithCancel(metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer "+c.key))
	}
	timer := time.AfterFunc(timeout, c.cancel)
	defer func() {
		if !timer.Stop() || err != nil {
			c.Close()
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
	if !s.Historical && !ack.Duplicate && s.UpdateArch != "" && c.onReceipt != nil {
		c.onReceipt(s, ack)
	}
	if opening {
		log.Printf("telemetry accepted, agent=%s helper=%s", s.AgentVersion, s.HelperVersion)
	}
	return nil
}
