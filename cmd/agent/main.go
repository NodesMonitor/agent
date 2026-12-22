package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	pb "github.com/NodesMonitor/monitoring/gen/agent/v1"
	common "github.com/NodesMonitor/monitoring/gen/common/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"log"
	randv2 "math/rand/v2"
	"net"
	"os"
	"strings"
	"time"
)

const version = "0.1.0"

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
	return grpc.NewClient(endpoint, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: certs, MinVersion: tls.VersionTLS12})))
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

func helperVersion() string {
	conn, err := net.DialTimeout("unix", "/run/nodemonitor/helper.sock", time.Second)
	if err != nil {
		return ""
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	fmt.Fprintln(conn, "status")
	var result struct{ Version string }
	if json.NewDecoder(conn).Decode(&result) != nil {
		return ""
	}
	return result.Version
}

func stream(client pb.TelemetryClient, cfg config, previous *cpuTime, backoff *time.Duration) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+cfg.Key)
	timer := time.AfterFunc(15*time.Second, cancel)
	defer timer.Stop()
	channel, err := client.Connect(ctx)
	if err != nil {
		return err
	}
	var session [16]byte
	rand.Read(session[:])
	for seq := uint64(1); ; seq++ {
		started := time.Now()
		sample := collect("/host", previous)
		sample.NodeId = cfg.Node
		sample.SessionId = fmt.Sprintf("%x", session)
		sample.Sequence = seq
		sample.AgentVersion = version
		sample.HelperVersion = helperVersion()
		if err = channel.Send(sample); err != nil {
			return err
		}
		receipt, err := channel.Recv()
		if err != nil {
			return err
		}
		if receipt.Sequence != seq {
			return fmt.Errorf("invalid receipt")
		}
		timer.Stop()
		*backoff = time.Second
		if seq == 1 {
			log.Printf("telemetry accepted, agent=%s helper=%s", version, sample.HelperVersion)
		}
		time.Sleep(time.Until(started.Add(30 * time.Second)))
		timer.Reset(15 * time.Second)
	}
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
	c, err := connect(cfg.Endpoint)
	if err != nil {
		log.Fatal(err)
	}
	defer c.Close()
	previous, _ := readCPU("/host")
	time.Sleep(time.Second)
	delay := time.Second
	for {
		err := stream(pb.NewTelemetryClient(c), cfg, &previous, &delay)
		log.Printf("telemetry interrupted: %s", status.Code(err))
		time.Sleep(delay + randv2.N(delay/2))
		delay = min(30*time.Second, 2*delay)
	}
}
