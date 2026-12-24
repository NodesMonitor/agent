package updates

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/NodesMonitor/agent/cmd/internal/release"
)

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
	data, err := io.ReadAll(io.LimitReader(resp.Body, release.MaxBinary+97))
	if err != nil {
		return nil, "download"
	}
	key, _ := os.ReadFile(root + "release.pub")
	return release.Verify(data, key, name)
}
