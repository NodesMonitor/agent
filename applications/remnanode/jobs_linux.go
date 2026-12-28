package remnanode

import (
	"bytes"
	"context"
	"crypto/ed25519"
	_ "embed"
	"encoding/json"
	"os"
	"os/exec"
	"regexp"
	"time"

	common "github.com/NodesMonitor/monitoring/gen/common/v1"
)

const root = "/opt/nodemonitor/"
const work = root + "updates/application/"
const pkg = "remnanode-v4"

//go:embed install.py
var installer string

//go:embed tuning.py
var tuning string

//go:embed blocklist.py
var blocklist string

//go:embed profile.json
var profile []byte

//go:embed manager.py
var manager []byte

//go:embed manifest.yml
var manifest []byte

type spec struct {
	ID, Node, Operation string
	Package             string `json:"package_id"`
	Expires             int64
}

var idPattern = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

func verify(job *common.ApplicationJob, key []byte, node string, now int64) (s spec, ok bool) {
	if len(key) != ed25519.PublicKeySize || len(job.Specification) > 16384 || !ed25519.Verify(key, job.Specification, job.Signature) || json.Unmarshal(job.Specification, &s) != nil {
		return
	}
	switch s.Operation {
	case "check", "install", "confirm", "host_check", "host_apply":
		ok = s.Node == node && idPattern.MatchString(node) && idPattern.MatchString(s.ID) && s.Package == pkg && s.Expires > now && s.Expires <= now+120
	}
	return
}

func parse(data []byte) (spec, []byte, bool) {
	var job common.ApplicationJob
	var cfg struct{ Node string }
	b, _ := os.ReadFile(root + "node.json")
	key, _ := os.ReadFile(root + "application.pub")
	if json.Unmarshal(data, &job) != nil || json.Unmarshal(b, &cfg) != nil {
		return spec{}, nil, false
	}
	s, ok := verify(&job, key, cfg.Node, time.Now().Unix())
	return s, job.Specification, ok
}

func write(name string, data []byte) bool {
	path := work + name
	return os.WriteFile(path+".tmp", data, 0600) == nil && os.Rename(path+".tmp", path) == nil
}

func Status() *common.ApplicationReport {
	r := &common.ApplicationReport{}
	if key, err := os.ReadFile(root + "application.pub"); err != nil || len(key) != 32 {
		return r
	}
	raw, _ := os.ReadFile(work + "report")
	if len(raw) > 0 && json.Unmarshal(raw, r) != nil {
		return &common.ApplicationReport{}
	}
	r.PackageId = pkg
	_, err := os.Stat("/opt/remnanode/docker-compose.yml")
	r.Installed = err == nil
	return r
}

func Active() bool {
	switch Status().Stage {
	case "", "ready", "failed", "succeeded":
		return false
	}
	return true
}

func Dispatch(data []byte) bool {
	s, _, ok := parse(data)
	if !ok || os.MkdirAll(work, 0700) != nil {
		return false
	}
	r := Status()
	if s.Operation == "confirm" {
		return r.JobId == s.ID && r.Stage == "firewall" && write("ack", []byte(s.ID))
	}
	if r.JobId == s.ID {
		return true
	}
	if Active() {
		return false
	}
	// A terminal result can be superseded, but a signed job cannot be replayed.
	marker, err := os.OpenFile(work+s.ID, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return false
	}
	marker.Close()
	// Preserve local proof of an interrupted v1 site install across read-only checks.
	if r.Stage == "failed" && r.Installed && idPattern.MatchString(r.JobId) {
		var report struct {
			Site bool `json:"site_started"`
		}
		raw, _ := os.ReadFile(work + "report")
		if json.Unmarshal(raw, &report) == nil && report.Site {
			for _, step := range r.Completed {
				if step == "rollback" && !write("failed-site", []byte(r.JobId)) {
					return false
				}
			}
		}
	}
	os.Remove(work + "ack")
	r = &common.ApplicationReport{JobId: s.ID, Stage: "checking"}
	raw, _ := json.Marshal(r)
	if !write("pending", data) || !write("report", raw) {
		os.Remove(work + "pending")
		os.Remove(work + s.ID)
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if exec.CommandContext(ctx, "systemctl", "--no-block", "start", "nodemonitor-application.service").Run() != nil {
		fail("busy")
		return false
	}
	return true
}

func fail(reason string) {
	os.Remove(work + "pending")
	r := Status()
	r.Stage = "failed"
	r.Reason = reason
	raw, _ := json.Marshal(r)
	write("report", raw)
}

func Run(recoverOnly bool) {
	if !Active() {
		return
	}
	data, err := os.ReadFile(work + "pending")
	os.Remove(work + "pending")
	var body []byte
	if !recoverOnly && err == nil {
		s, raw, ok := parse(data)
		if !ok || s.ID != Status().JobId || s.Operation == "confirm" {
			fail("invalid")
			return
		}
		body = raw
	}
	if !write("manager", manager) || !write("manifest", manifest) || !write("profile", profile) {
		fail("storage")
		return
	}
	cmd := exec.Command("/usr/bin/python3", "-I", "-c", blocklist+"\n"+tuning+"\n"+installer)
	cmd.Dir = work
	cmd.Stdin = bytes.NewReader(body)
	cmd.Env = []string{"PATH=/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8", "DEBIAN_FRONTEND=noninteractive", "HOME=/root"}
	if cmd.Run() != nil && Active() && (recoverOnly || len(body) == 0) {
		fail("interrupted")
	}
}
