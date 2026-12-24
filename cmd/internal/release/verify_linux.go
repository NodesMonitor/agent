package release

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"debug/elf"
	"regexp"
	"runtime"
	"strconv"
	"strings"
)

const MaxBinary = 64 << 20

var versionPattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,4})(\.(0|[1-9][0-9]{0,4})){2}$`)

func ValidVersion(version string) bool { return versionPattern.MatchString(version) }

func Newer(v, old string) bool {
	if !versionPattern.MatchString(v) || !versionPattern.MatchString(old) {
		return false
	}
	a, b := strings.Split(v, "."), strings.Split(old, ".")
	if a[0] != b[0] {
		return false
	}
	for i := 1; i < 3; i++ {
		x, _ := strconv.Atoi(a[i])
		y, _ := strconv.Atoi(b[i])
		if x != y {
			return x > y
		}
	}
	return false
}

func Verify(data, key []byte, name string) ([]byte, string) {
	if len(data) <= 96 || len(data) > 96+MaxBinary || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, append([]byte("NodeMonitor-v1:linux:"+name+":"), data[64:96]...), data[:64]) {
		return nil, "untrusted"
	}
	binary := data[96:]
	sum := sha256.Sum256(binary)
	if !bytes.Equal(sum[:], data[64:96]) {
		return nil, "digest"
	}
	f, err := elf.NewFile(bytes.NewReader(binary))
	if err != nil {
		return nil, "incompatible"
	}
	defer f.Close()
	machine := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}[runtime.GOARCH]
	if machine == 0 || f.Machine != machine || f.Class != elf.ELFCLASS64 || f.Type != elf.ET_EXEC {
		return nil, "incompatible"
	}
	return binary, ""
}
