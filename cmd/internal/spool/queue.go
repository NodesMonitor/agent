// Package spool stores unacknowledged packets. A single delivery loop owns a Queue.
package spool

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	pb "github.com/NodesMonitor/monitoring/gen/agent/v1"
	"google.golang.org/protobuf/proto"
)

const Limit = 20 << 20
const maxPacket = 128 << 10
const block = 4096

type entry struct {
	id   uint64
	size int64
}
type Queue struct {
	dir, node     string
	limit, used   int64
	next, dropped uint64
	items         []entry
}
type Stats struct {
	Bytes, Limit, Samples, Dropped uint64
}

func (q *Queue) Stats() Stats {
	return Stats{uint64(q.used), uint64(q.limit), uint64(len(q.items)), q.dropped}
}

func allocation(size int64) int64 { return max(block, (size+block-1)/block*block) }
func name(id uint64) string       { return fmt.Sprintf("%020d.pkt", id) }

func Open(dir, node string, limit int64) (*Queue, error) {
	if node == "" || limit < block {
		return nil, errors.New("invalid queue configuration")
	}
	q := &Queue{dir: dir, node: node, limit: limit}
	// The loss record is committed before an eviction. On restart finish any
	// interrupted deletion without counting the same packet twice.
	var through uint64
	data, err := os.ReadFile(filepath.Join(dir, "loss"))
	if err == nil {
		if len(data) != 20 || binary.BigEndian.Uint32(data[16:]) != crc32.ChecksumIEEE(data[:16]) {
			return nil, errors.New("invalid loss record")
		}
		q.dropped = binary.BigEndian.Uint64(data)
		through = binary.BigEndian.Uint64(data[8:])
		q.next = through
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		if f.Name() == ".pending" {
			if err := os.Remove(filepath.Join(dir, f.Name())); err != nil {
				return nil, err
			}
			continue
		}
		id, err := strconv.ParseUint(strings.TrimSuffix(f.Name(), ".pkt"), 10, 64)
		if err != nil || id == 0 || name(id) != f.Name() {
			continue
		}
		info, err := f.Info()
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, errors.New("invalid packet file")
		}
		if id <= through {
			if err := os.Remove(filepath.Join(dir, f.Name())); err != nil {
				return nil, err
			}
			continue
		}
		q.add(entry{id, allocation(info.Size())})
	}
	for q.used > limit {
		if err := q.DropOldest(); err != nil {
			return nil, err
		}
	}
	return q, nil
}

func (q *Queue) add(e entry) {
	q.items = append(q.items, e)
	q.used += e.size
	q.next = e.id
}

func (q *Queue) syncDir() error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(q.dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Publish only a complete packet. A crash before rename leaves a disposable
// temporary file, after rename replay is safe even if the ACK was lost.
func (q *Queue) publish(file string, data []byte) error {
	tmp := filepath.Join(q.dir, ".pending")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(tmp, filepath.Join(q.dir, file))
}

func (q *Queue) Append(s *pb.Sample) (uint64, error) {
	if s.NodeId != q.node || s.SessionId == "" || s.Sequence == 0 {
		return 0, errors.New("invalid packet identity")
	}
	data, err := proto.Marshal(s)
	if err != nil {
		return 0, err
	}
	// Leave room for the historical flag on replay.
	if len(data) > maxPacket-2 {
		return 0, errors.New("packet too large")
	}
	data = binary.BigEndian.AppendUint32(data, crc32.ChecksumIEEE(data))
	size := allocation(int64(len(data)))
	if size > q.limit {
		return 0, errors.New("packet exceeds queue limit")
	}
	for q.used+size > q.limit {
		if err := q.DropOldest(); err != nil {
			return 0, err
		}
	}
	id := q.next + 1
	if err := q.publish(name(id), data); err != nil {
		return 0, err
	}
	q.add(entry{id, size})
	return id, q.syncDir()
}

func (q *Queue) remove(i int) error {
	e := q.items[i]
	if err := os.Remove(filepath.Join(q.dir, name(e.id))); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	q.used -= e.size
	if i == 0 {
		q.items = q.items[1:]
	} else {
		q.items = q.items[:i]
	}
	return q.syncDir()
}

// At most one packet is in flight: either the newest heartbeat or the FIFO head.
func (q *Queue) Ack(id uint64) error {
	if len(q.items) > 0 {
		if q.items[0].id == id {
			return q.remove(0)
		}
		if last := len(q.items) - 1; q.items[last].id == id {
			return q.remove(last)
		}
	}
	return errors.New("unknown packet receipt")
}

func (q *Queue) DropOldest() error {
	if len(q.items) == 0 {
		return errors.New("empty queue")
	}
	data := binary.BigEndian.AppendUint64(nil, q.dropped+1)
	data = binary.BigEndian.AppendUint64(data, q.items[0].id)
	data = binary.BigEndian.AppendUint32(data, crc32.ChecksumIEEE(data))
	if err := q.publish("loss", data); err != nil {
		return err
	}
	if err := q.syncDir(); err != nil {
		return err
	}
	q.dropped++
	return q.remove(0)
}

func (q *Queue) Oldest() (*pb.Sample, uint64, error) {
	for len(q.items) > 0 {
		id := q.items[0].id
		f, err := os.Open(filepath.Join(q.dir, name(id)))
		if err != nil {
			return nil, 0, err
		}
		data, err := io.ReadAll(io.LimitReader(f, maxPacket+5))
		f.Close()
		if err != nil {
			return nil, 0, err
		}
		packet := new(pb.Sample)
		n := len(data) - 4
		if n > 0 && n <= maxPacket-2 && crc32.ChecksumIEEE(data[:n]) == binary.BigEndian.Uint32(data[n:]) &&
			proto.Unmarshal(data[:n], packet) == nil && packet.NodeId == q.node && packet.SessionId != "" && packet.Sequence != 0 {
			packet.Historical = true
			return packet, id, nil
		}
		if err := q.DropOldest(); err != nil {
			return nil, 0, err
		}
	}
	return nil, 0, nil
}
