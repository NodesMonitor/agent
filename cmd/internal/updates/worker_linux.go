package updates

import (
	"bytes"
	"errors"
	"os"
	"runtime"
	"time"

	"github.com/NodesMonitor/agent/cmd/internal/release"
	"golang.org/x/sys/unix"
)

func (op *operation) apply(cfg nodeConfig) error {
	j := op.Job
	path, backup, mode := op.paths()
	old, err := os.ReadFile(path)
	if err != nil {
		return op.save("failed", "storage", false)
	}
	previous := op.HelperVersion
	if j.Component == "agent" {
		match := imageLine.FindAllSubmatch(old, -1)
		if len(match) != 1 {
			return op.save("failed", "incompatible", false)
		}
		previous = string(match[0][1])
	}
	if !release.Newer(j.Version, previous) {
		return op.save("failed", "incompatible", false)
	}
	binary, reason := download(cfg, j.Component+"-"+j.Version+"-"+runtime.GOARCH+".nmu")
	if reason != "" {
		return op.save("failed", reason, false)
	}
	if j.Component == "agent" {
		if !build(binary, j.Version) {
			return op.save("failed", "apply", false)
		}
		binary = bytes.Replace(old, []byte(imagePrefix+previous), []byte(imagePrefix+j.Version), 1)
	}
	if atomicWrite(backup, old, mode) != nil {
		return op.save("failed", "storage", false)
	}
	if err = op.save("applying", "", false); err != nil {
		return err
	}
	if !op.replace(binary) {
		return op.rollback("apply")
	}
	if err = op.save("verifying", "", false); err != nil {
		return op.rollback("storage")
	}
	for i := 0; i < 75; i++ {
		if _, err = os.Stat(stateDir + j.Id + ".ack"); err == nil {
			return op.save("succeeded", "", false)
		}
		time.Sleep(time.Second)
	}
	return op.rollback("timeout")
}

func Run(recovering bool) error {
	lock, err := os.OpenFile("/run/nodemonitor-install.lock", os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
		return err
	}
	var op operation
	if err = readJSON(current, &op); os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !op.active() {
		return nil
	}
	var cfg nodeConfig
	if readJSON(root+"node.json", &cfg) != nil || !validJob(op.Job, cfg.Node) {
		return errors.New("invalid job")
	}
	if op.Result.Stage != "checking" {
		return op.rollback("interrupted")
	}
	if recovering {
		return op.save("failed", "interrupted", false)
	}
	return op.apply(cfg)
}
