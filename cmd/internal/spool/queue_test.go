package spool

import (
	"os"
	"path/filepath"
	"testing"

	pb "github.com/NodesMonitor/monitoring/gen/agent/v1"
)

func packet(session string, seq uint64) *pb.Sample {
	return &pb.Sample{NodeId: "server", SessionId: session, Sequence: seq, MeasuredUnixMs: 100 + int64(seq)}
}
func openTest(t *testing.T, dir string, blocks int64) *Queue {
	t.Helper()
	q, err := Open(dir, "server", blocks*block)
	if err != nil {
		t.Fatal(err)
	}
	return q
}
func appendTest(t *testing.T, q *Queue, s *pb.Sample) uint64 {
	t.Helper()
	id, err := q.Append(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestRestartAndReceiptLoss(t *testing.T) {
	dir := t.TempDir()
	q := openTest(t, dir, 4)
	first := appendTest(t, q, packet("old", 1))
	second := appendTest(t, q, packet("old", 2))
	if err := os.WriteFile(filepath.Join(dir, ".pending"), []byte("interrupted"), 0600); err != nil {
		t.Fatal(err)
	}
	q = openTest(t, dir, 4)
	current := appendTest(t, q, packet("new", 1))
	if q.Ack(second) == nil {
		t.Fatal("removed an unrelated packet")
	}
	if err := q.Ack(current); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		q = openTest(t, dir, 4)
		s, id, err := q.Oldest()
		if err != nil || id != first || !s.Historical || s.SessionId != "old" || s.Sequence != 1 || s.MeasuredUnixMs != 101 {
			t.Fatal(s, id, err)
		}
	}
	if err := q.Ack(first); err != nil {
		t.Fatal(err)
	}
	if _, id, err := q.Oldest(); id != second || err != nil {
		t.Fatal(id, err)
	}
	if err := q.Ack(second); err != nil {
		t.Fatal(err)
	}
	if stats := openTest(t, dir, 4).Stats(); stats.Bytes != 0 || stats.Samples != 0 || stats.Dropped != 0 {
		t.Fatal(stats)
	}
}

func TestBoundAndCorruption(t *testing.T) {
	dir := t.TempDir()
	q := openTest(t, dir, 3)
	for i := 1; i <= 5; i++ {
		appendTest(t, q, packet("a", uint64(i)))
	}
	if stats := q.Stats(); stats.Bytes != 3*block || stats.Samples != 3 || stats.Dropped != 2 {
		t.Fatal(stats)
	}
	// Simulate a crash after the loss marker was synced but before unlink.
	for _, id := range []uint64{2, 3} {
		if err := os.WriteFile(filepath.Join(dir, name(id)), []byte("bad packet"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	q = openTest(t, dir, 3)
	s, id, err := q.Oldest()
	if err != nil || s.Sequence != 4 || id != 4 {
		t.Fatal(s, id, err)
	}
	if stats := openTest(t, dir, 3).Stats(); stats.Dropped != 3 || stats.Bytes != 2*block {
		t.Fatal(stats)
	}
	bad := packet("a", 6)
	bad.NodeId = "other"
	if _, err = q.Append(bad); err == nil {
		t.Fatal("foreign packet")
	}
	if _, err = Open(dir, "other", block-1); err == nil {
		t.Fatal("invalid limit")
	}
}
