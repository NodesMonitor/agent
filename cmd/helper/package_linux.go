package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"debug/elf"
	"io"
	"net/http"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const maxBinary = 64 << 20

var versionPattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,4})(\.(0|[1-9][0-9]{0,4})){2}$`)

func newer(v, old string) bool {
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

func verify(data, key []byte, name string) ([]byte, string) {
	if len(data) <= 96 || len(data) > 96+maxBinary || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, append([]byte("NodeMonitor-v1:linux:"+name+":"), data[64:96]...), data[:64]) {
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
func download(cfg nodeConfig, name string) ([]byte, string) {
	certs := x509.NewCertPool()
	ca, err := os.ReadFile(root + "ca.crt")
	if err != nil || !certs.AppendCertsFromPEM(ca) {
		return nil, "download"
	}
	c := http.Client{Timeout: 40 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: certs, MinVersion: tls.VersionTLS12}}}
	defer c.CloseIdleConnections()
	resp, err := c.Get("https://" + cfg.Endpoint + "/releases/" + name)
	if err != nil {
		return nil, "download"
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "download"
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBinary+97))
	if err != nil {
		return nil, "download"
	}
	key, _ := os.ReadFile(root + "release.pub")
	return verify(data, key, name)
}
