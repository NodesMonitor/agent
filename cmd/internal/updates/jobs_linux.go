package updates

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/NodesMonitor/agent/cmd/internal/host"
	"github.com/NodesMonitor/agent/cmd/internal/release"
	common "github.com/NodesMonitor/monitoring/gen/common/v1"
)

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

type nodeConfig struct{ Node, Endpoint string }

func Configure() error {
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

func Active() bool {
	var op operation
	return readJSON(current, &op) == nil && op.active()
}

func UpdateStatus(status *host.Status) {
	if _, ok := config(); ok {
		status.UpdateArch = runtime.GOARCH
	}
	var op operation
	if readJSON(current, &op) == nil {
		status.UpdateResult = op.Result
	}
}

func validJob(j *common.UpdateJob, node string) bool {
	return j != nil && j.NodeId == node && uuidPattern.MatchString(j.Id) && release.ValidVersion(j.Version) && (j.Component == "agent" || j.Component == "helper")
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

// Inspect exact duplicates before the busy check. A delayed delivery of a
// completed job must not start work or disturb an unrelated active job.
func (op *operation) replay(dir string, job *common.UpdateJob) (known, accepted bool) {
	previous := op
	if op.Job.GetId() != job.Id {
		previous = new(operation)
		if err := readJSON(dir+job.Id+".json", previous); err != nil {
			return !os.IsNotExist(err), false
		}
	}
	old := previous.Job
	return true, old != nil && old.Id == job.Id && old.NodeId == job.NodeId &&
		old.Component == job.Component && old.Version == job.Version
}

func Dispatch(line string) bool {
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
		if known, accepted := op.replay(stateDir, &j); known {
			return accepted
		}
		if op.active() {
			return false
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
