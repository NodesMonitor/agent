package updates

import (
	"encoding/json"
	"os"
	"path/filepath"

	common "github.com/NodesMonitor/monitoring/gen/common/v1"
)

const root = "/opt/nodemonitor/"
const stateDir = root + "updates/"
const current = stateDir + "current.json"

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
