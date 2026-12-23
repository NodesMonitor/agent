package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"time"

	"golang.org/x/sys/unix"
)

const (
	helperPath  = root + "bin/nodemonitor-helper"
	composePath = root + "docker-compose.yml"
	imagePrefix = "    image: nodemonitor-agent:"
	helperUnit  = "nodemonitor-helper.service"
)

var imageLine = regexp.MustCompile(`(?m)^    image: nodemonitor-agent:([0-9.]+)$`)

func run(timeout time.Duration, command string, args ...string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, command, args...)
	cmd.Dir = root
	return cmd.Run() == nil
}
func build(binary []byte, version string) bool {
	dir, err := os.MkdirTemp(stateDir, "build-")
	if err != nil {
		return false
	}
	defer os.RemoveAll(dir)
	const dockerfile = "FROM scratch\nCOPY agent /agent\nUSER 65532:65532\nWORKDIR /config\nENTRYPOINT [\"/agent\"]\n"
	// systemd starts us with umask 0077. COPY must preserve execute access for UID 65532.
	return atomicWrite(dir+"/agent", binary, 0755) == nil &&
		os.WriteFile(dir+"/Dockerfile", []byte(dockerfile), 0600) == nil &&
		run(60*time.Second, "docker", "build", "--network=none", "-t", "nodemonitor-agent:"+version, dir)
}
func (op *operation) paths() (string, string, os.FileMode) {
	if op.Job.Component == "agent" {
		return composePath, root + "backups/compose.yml", 0600
	}
	return helperPath, root + "backups/helper", 0755
}
func (op *operation) replace(data []byte) bool {
	path, _, mode := op.paths()
	if atomicWrite(path, data, mode) != nil {
		return false
	}
	if op.Job.Component == "helper" {
		return run(20*time.Second, "systemctl", "restart", helperUnit) && run(5*time.Second, "systemctl", "is-active", "--quiet", helperUnit)
	}
	return run(45*time.Second, "docker", "compose", "up", "-d", "--pull", "never", "--force-recreate", "agent")
}
func (op *operation) rollback(reason string) error {
	_, backup, _ := op.paths()
	data, err := os.ReadFile(backup)
	_ = op.save("rolling_back", reason, false)
	if err != nil || !op.replace(data) {
		return op.save("failed", "rollback_failed", false)
	}
	return op.save("failed", reason, true)
}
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
	if !newer(j.Version, previous) {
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
func worker(recovering bool) error {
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
