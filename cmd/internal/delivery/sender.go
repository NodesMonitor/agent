package delivery

import (
	"log"
	"time"

	"github.com/NodesMonitor/agent/cmd/internal/spool"
	pb "github.com/NodesMonitor/monitoring/gen/agent/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const batchSize = 16

// Sender persists fresh samples before sending them and replays the backlog
// only while a full exchange still fits before the next measurement.
type Sender struct {
	timeout  time.Duration
	dir      string
	queue    *spool.Queue
	exchange func(*pb.Sample) error
}

func New(dir string, timeout time.Duration, exchange func(*pb.Sample) error) *Sender {
	return &Sender{dir: dir, timeout: timeout, exchange: exchange}
}

// Queue statistics describe the backlog immediately before this measurement.
// If storage fails, still try the live channel and retry opening storage next tick.
func (d *Sender) fresh(s *pb.Sample) error {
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
func (d *Sender) batch(next time.Time) (int, error) {
	sent := 0
	for d.queue != nil && sent < batchSize && time.Until(next) > d.timeout+time.Second {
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

func (d *Sender) Deliver(s *pb.Sample, next time.Time) error {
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
