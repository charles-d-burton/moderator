package enroll

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strings"
	"time"
)

type EnrollRequest struct {
	EnrollToken  string `json:"enroll_token"`
	StudentEmail string `json:"student_email"`
	DeviceName   string `json:"device_name"`
	PublicKey    string `json:"public_key"`
	OS           string `json:"os"`
	AgentVersion string `json:"agent_version"`
}

type EnrollResponse struct {
	TunnelIP         string `json:"tunnel_ip"`             // e.g. "10.100.0.42/32"
	TunnelIP6        string `json:"tunnel_ip6,omitempty"`  // e.g. "fd00:100::0:42/128"
	DNSServer        string `json:"dns_server"`            // e.g. "10.100.0.1"
	DNSServer6       string `json:"dns_server6,omitempty"` // e.g. "fd00:100::1"
	GatewayPublicKey string `json:"gateway_public_key"`    // Base64 WireGuard public key
	GatewayEndpoint  string `json:"gateway_endpoint"`      // e.g. "gateway.school.edu:51820"
	PortalURL        string `json:"portal_url"`
	CACertPEM        string `json:"ca_cert_pem"`
}

type HeartbeatRequest struct {
	PublicKey    string `json:"public_key"`
	OS           string `json:"os"`
	AgentVersion string `json:"agent_version"`
}

type Client struct {
	httpClient *http.Client
}

func NewClient() *Client {
	return &Client{httpClient: &http.Client{Timeout: 12 * time.Second}}
}

func (c *Client) Enroll(ctx context.Context, serverURL string, reqBody EnrollRequest) (EnrollResponse, error) {
	if reqBody.OS == "" {
		reqBody.OS = runtime.GOOS
	}
	if reqBody.AgentVersion == "" {
		reqBody.AgentVersion = "1.0.0"
	}
	raw, err := json.Marshal(reqBody)
	if err != nil {
		return EnrollResponse{}, err
	}
	endpoint := strings.TrimRight(serverURL, "/") + "/api/agents/enroll"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return EnrollResponse{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return EnrollResponse{}, err
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if resp.StatusCode >= 300 {
		return EnrollResponse{}, fmt.Errorf("enroll HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out EnrollResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return EnrollResponse{}, err
	}
	return out, nil
}

func (c *Client) Heartbeat(ctx context.Context, serverURL, publicKey string) error {
	raw, _ := json.Marshal(HeartbeatRequest{
		PublicKey:    publicKey,
		OS:           runtime.GOOS,
		AgentVersion: "1.0.0",
	})
	endpoint := strings.TrimRight(serverURL, "/") + "/api/agents/heartbeat"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("heartbeat HTTP %d", resp.StatusCode)
	}
	return nil
}
