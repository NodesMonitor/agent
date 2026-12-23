package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"os"
	"runtime"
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

func TestPackageBindsTargetAndPayload(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	name := "agent-0.4.0-" + runtime.GOARCH + ".nmu"
	content, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	sig := ed25519.Sign(priv, append([]byte("NodeMonitor-v1:linux:"+name+":"), sum[:]...))
	packet := append(append(sig, sum[:]...), content...)
	if _, why := verify(packet, pub, name); why != "" {
		t.Fatal(why)
	}
	if _, why := verify(packet, pub, "helper-0.4.0-amd64.nmu"); why != "untrusted" {
		t.Fatal(why)
	}
	if _, why := verify(packet[:80], pub, name); why != "untrusted" {
		t.Fatal(why)
	}
	packet[96] ^= 1
	if _, why := verify(packet, pub, name); why != "digest" {
		t.Fatal(why)
	}
	packet[0] ^= 1
	if _, why := verify(packet, pub, name); why != "untrusted" {
		t.Fatal(why)
	}
}

func TestUpdateScopeAndConfirmation(t *testing.T) {
	j := &common.UpdateJob{Id: "00000000-0000-0000-0000-000000000001", NodeId: "local", Version: host.Version, Component: "helper"}
	if !validJob(j, "local") || validJob(j, "different") {
		t.Fatal("node scope")
	}
	for _, bad := range []string{"../agent", "0.1.1;id", "1.1", "00.1.1", "1.0.0", "0.2.0", "0.3.0"} {
		if newer(bad, "0.3.0") {
			t.Fatal(bad)
		}
	}
	if !newer("0.10.0", "0.9.9") {
		t.Fatal("numeric order")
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
