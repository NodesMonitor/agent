package remnanode

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"

	common "github.com/NodesMonitor/monitoring/gen/common/v1"
)

func TestSignedJobs(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	node := "00000000-0000-0000-0000-000000000001"
	id := "00000000-0000-0000-0000-000000000002"
	for _, tc := range []struct {
		id, node, op, p string
		now             int64
		want            bool
	}{
		{id, node, "check", pkg, 50, true},
		{id, node, "install", pkg, 50, true},
		{id, node, "confirm", pkg, 50, true},
		{id, node, "host_check", pkg, 50, true},
		{id, node, "host_apply", pkg, 50, true},
		{id, node, "host_apply", "remnanode-v3", 50, false},
		{id, node, "host_apply", "remnanode-v2", 50, false},
		{id, id, "install", pkg, 50, false},
		{id, node, "install", pkg, 100, false},
		{"../", node, "check", pkg, 50, false},
		{id, node, "shell", pkg, 50, false},
		{id, node, "install", "other", 50, false},
	} {
		body, _ := json.Marshal(spec{ID: tc.id, Node: tc.node, Operation: tc.op, Package: tc.p, Expires: 100})
		j := &common.ApplicationJob{Specification: body, Signature: ed25519.Sign(priv, body)}
		if _, ok := verify(j, pub, node, tc.now); ok != tc.want {
			t.Fatal(tc)
		}
		j.Signature[0] ^= 1
		if _, ok := verify(j, pub, node, tc.now); ok {
			t.Fatal("modified job accepted")
		}
	}
}

func TestEmbeddedPackage(t *testing.T) {
	var doc struct {
		ID       string
		Defaults map[string]any
	}
	if json.Unmarshal(manifest, &doc) != nil || doc.ID != pkg || doc.Defaults["api_port"] != float64(2222) || doc.Defaults["http"] != true {
		t.Fatal("manifest mismatch")
	}
	if len(manager) == 0 || len(installer) == 0 || len(blocklist) == 0 {
		t.Fatal("missing installer")
	}
}
