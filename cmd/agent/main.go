package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"github.com/NodesMonitor/agent/cmd/internal/host"
	pb "github.com/NodesMonitor/monitoring/gen/agent/v1"
	common "github.com/NodesMonitor/monitoring/gen/common/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"log"
	"net"
	"os"
	"strings"
	"time"
)

var version = host.Version

type config struct {
	Endpoint string
	Node     string
	Key      string
}

func connect(endpoint string) (*grpc.ClientConn, error) {
	certs, err := x509.SystemCertPool()
	if err != nil {
		certs = x509.NewCertPool()
	}
	data, err := os.ReadFile("ca.crt")
	if err == nil && len(data) > 0 && !certs.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("invalid CA")
	}
	retry := grpc.ConnectParams{Backoff: backoff.Config{BaseDelay: time.Second, Multiplier: 2, Jitter: 0.25, MaxDelay: 30 * time.Second}, MinConnectTimeout: 5 * time.Second}
	return grpc.NewClient(endpoint, grpc.WithConnectParams(retry), grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: certs, MinVersion: tls.VersionTLS12})))
}

func enroll(endpoint string) error {
	if _, _, err := net.SplitHostPort(endpoint); err != nil {
		return fmt.Errorf("invalid endpoint")
	}
	token, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil {
		return fmt.Errorf("missing token")
	}
	node, secret, ok := strings.Cut(strings.TrimSpace(token), ".")
	if !ok {
		return fmt.Errorf("invalid token")
	}
	file, err := os.OpenFile("credentials.tmp", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	c, err := connect(endpoint)
	if err != nil {
		return err
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	id, err := pb.NewTelemetryClient(c).Register(ctx, &common.Enrollment{NodeId: node, Token: secret, AgentVersion: version})
	if err != nil {
		return fmt.Errorf("registration failed: %s", status.Code(err))
	}
	if id.NodeId != node || id.Key == "" {
		return fmt.Errorf("invalid credential")
	}
	if err = json.NewEncoder(file).Encode(config{endpoint, id.NodeId, id.Key}); err != nil {
		return err
	}
	if err = file.Sync(); err != nil {
		return err
	}
	return os.Rename("credentials.tmp", "credentials.json")
}

func sameRegistration(cfg config, endpoint, token string) bool {
	node, secret, ok := strings.Cut(strings.TrimSpace(token), ".")
	return ok && node != "" && secret != "" && cfg.Key != "" && cfg.Node == node && cfg.Endpoint == endpoint
}

func main() {
	if len(os.Args) == 3 && os.Args[1] == "enroll" {
		if err := enroll(os.Args[2]); err != nil {
			log.Fatal(err)
		}
		return
	}
	file, err := os.Open("credentials.json")
	if err != nil {
		log.Fatal(err)
	}
	var cfg config
	if json.NewDecoder(file).Decode(&cfg) != nil || cfg.Key == "" {
		log.Fatal("invalid credentials")
	}
	file.Close()
	if len(os.Args) == 3 && os.Args[1] == "matches" {
		token, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil || !sameRegistration(cfg, os.Args[2], token) {
			log.Fatal("existing node or endpoint differs")
		}
		return
	}
	c, err := connect(cfg.Endpoint)
	if err != nil {
		log.Fatal(err)
	}
	defer c.Close()
	go applications(pb.NewTelemetryClient(c), cfg)
	run(pb.NewTelemetryClient(c), cfg)
}
