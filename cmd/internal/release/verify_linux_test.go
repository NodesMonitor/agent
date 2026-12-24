package release

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"os"
	"runtime"
	"testing"
)

func TestPackageBindsTargetAndPayload(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	name := "agent-0.4.0-" + runtime.GOARCH + ".nmu"
	content, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(content)
	sig := ed25519.Sign(priv, append([]byte("NodeMonitor-v1:linux:"+name+":"), sum[:]...))
	packet := append(append(sig, sum[:]...), content...)
	if _, why := Verify(packet, pub, name); why != "" {
		t.Fatal(why)
	}
	if _, why := Verify(packet, pub, "helper-0.4.0-amd64.nmu"); why != "untrusted" {
		t.Fatal(why)
	}
	if _, why := Verify(packet[:80], pub, name); why != "untrusted" {
		t.Fatal(why)
	}
	packet[96] ^= 1
	if _, why := Verify(packet, pub, name); why != "digest" {
		t.Fatal(why)
	}
	packet[0] ^= 1
	if _, why := Verify(packet, pub, name); why != "untrusted" {
		t.Fatal(why)
	}
}

func TestVersionOrder(t *testing.T) {
	for _, bad := range []string{"../agent", "0.1.1;id", "1.1", "00.1.1", "1.0.0", "0.2.0", "0.3.0"} {
		if Newer(bad, "0.3.0") {
			t.Fatal(bad)
		}
	}
	if !Newer("0.10.0", "0.9.9") {
		t.Fatal("numeric order")
	}
}
