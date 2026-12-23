package main

import (
	"encoding/json"
	"errors"
	"github.com/NodesMonitor/agent/cmd/internal/host"
	common "github.com/NodesMonitor/monitoring/gen/common/v1"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const root = "/opt/nodemonitor/"
const stateDir = root + "updates/"
const current = stateDir + "current.json"

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

type nodeConfig struct{ Node, Endpoint string }
type operation struct {
	HelperVersion string
	Job           *common.UpdateJob
	Result        *common.UpdateResult
}

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	f, err := os.CreateTemp(dir.Name(), ".nm-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		return err
	}
	return dir.Sync()
}
func readJSON(path string, dst any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, dst)
}
func configure() error {
	var cfg nodeConfig
	if err := readJSON(root+"credentials.json", &cfg); err != nil {
		return err
	}
	h, p, err := net.SplitHostPort(cfg.Endpoint)
	if err != nil || h == "" || p == "" || strings.ContainsAny(cfg.Endpoint, "/@?#%") || !uuidPattern.MatchString(cfg.Node) {
		return errors.New("invalid node configuration")
	}
	data, _ := json.Marshal(cfg)
	return atomicWrite(root+"node.json", data, 0600)
}
func config() (cfg nodeConfig, ok bool) {
	key, err := os.ReadFile(root + "release.pub")
	ok = err == nil && len(key) == 32 && readJSON(root+"node.json", &cfg) == nil && uuidPattern.MatchString(cfg.Node)
	return cfg, ok
}
func (op *operation) active() bool {
	return op.Result != nil && op.Result.Stage != "failed" && op.Result.Stage != "succeeded"
}
func (op *operation) save(stage, reason string, rolled bool) error {
	op.Result = &common.UpdateResult{Id: op.Job.Id, Stage: stage, Reason: reason, RolledBack: rolled}
	data, err := json.Marshal(op)
	if err != nil {
		return err
	}
	return atomicWrite(current, data, 0600)
}
func updateStatus(status *host.Status) {
	if _, ok := config(); ok {
		status.UpdateArch = runtime.GOARCH
	}
	var op operation
	if readJSON(current, &op) == nil {
		status.UpdateResult = op.Result
	}
}
func validJob(j *common.UpdateJob, node string) bool {
	return j != nil && j.NodeId == node && uuidPattern.MatchString(j.Id) && versionPattern.MatchString(j.Version) && (j.Component == "agent" || j.Component == "helper")
}
func (op *operation) confirmedBy(v []string) bool {
	if len(v) != 4 || !op.active() || v[0] != op.Job.NodeId || v[1] != op.Job.Id || (op.Result.Stage != "applying" && op.Result.Stage != "verifying") {
		return false
	}
	if op.Job.Component == "agent" {
		return v[2] == op.Job.Version
	}
	return v[3] == op.Job.Version && host.Version == op.Job.Version
}
func dispatch(line string) bool {
	cfg, ok := config()
	if !ok {
		return false
	}
	var op operation
	if err := readJSON(current, &op); err != nil && !os.IsNotExist(err) {
		return false
	}
	verb, body, ok := strings.Cut(line, " ")
	if !ok {
		return false
	}
	switch verb {
	case "confirm":
		var values []string
		return json.Unmarshal([]byte(body), &values) == nil && op.confirmedBy(values) && atomicWrite(stateDir+op.Job.Id+".ack", nil, 0600) == nil
	case "update":
		var j common.UpdateJob
		if json.Unmarshal([]byte(body), &j) != nil || !validJob(&j, cfg.Node) {
			return false
		}
		if op.Job.GetId() == j.Id {
			return true
		}
		if op.active() {
			return false
		}
		if _, err := os.Stat(stateDir + j.Id + ".json"); !os.IsNotExist(err) {
			return err == nil
		}
		if op.Job != nil {
			data, _ := json.Marshal(op)
			if atomicWrite(stateDir+op.Job.Id+".json", data, 0600) != nil {
				return false
			}
			os.Remove(stateDir + op.Job.Id + ".ack")
		}
		op.Job = &j
		op.HelperVersion = host.Version
		if op.save("checking", "", false) != nil {
			return false
		}
		if !run(1*time.Second, "systemctl", "--no-block", "start", "nodemonitor-update.service") {
			_ = op.save("failed", "apply", false)
			return false
		}
		return true
	}
	return false
}
