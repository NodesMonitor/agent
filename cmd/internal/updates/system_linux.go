package updates

import (
	"context"
	"os"
	"os/exec"
	"regexp"
	"time"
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
