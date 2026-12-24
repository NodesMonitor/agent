package updates

import (
	"os"
	"testing"

	"github.com/NodesMonitor/agent/cmd/internal/host"
	common "github.com/NodesMonitor/monitoring/gen/common/v1"
)

func TestContainerExecutablePermissions(t *testing.T) {
	path := t.TempDir() + "/agent"
	if err := atomicWrite(path, []byte("fixture"), 0755); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0755 {
		t.Fatal("agent must be executable by the unprivileged user")
	}
}

func TestUpdateScopeAndConfirmation(t *testing.T) {
	j := &common.UpdateJob{Id: "00000000-0000-0000-0000-000000000001", NodeId: "local", Version: host.Version, Component: "helper"}
	if !validJob(j, "local") || validJob(j, "different") {
		t.Fatal("node scope")
	}
	op := operation{Job: j, Result: &common.UpdateResult{Id: j.Id, Stage: "verifying"}}
	v := []string{"local", j.Id, "0.3.1", host.Version}
	if !op.confirmedBy(v) {
		t.Fatal("missing confirmation")
	}
	v[3] = "0.3.1"
	if op.confirmedBy(v) {
		t.Fatal("wrong version")
	}
	v[3] = host.Version
	op.Result.Stage = "rolling_back"
	if op.confirmedBy(v) {
		t.Fatal("late ack")
	}
	op.Result.Stage = "failed"
	if op.active() {
		t.Fatal("terminal job")
	}
}
