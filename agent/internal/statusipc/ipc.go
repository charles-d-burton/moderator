package statusipc

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"
)

// State represents the endpoint protection state shown in the desktop status bar.
type State string

const (
	StateActive       State = "active"
	StateConnecting   State = "connecting"
	StateInactive     State = "inactive"
)

// Snapshot is the read-only status payload shared from privileged moderator-agentd
// to the unprivileged desktop tray app (moderator-tray).
type Snapshot struct {
	State         State     `json:"state"`
	ConfigState   string    `json:"config_state"`
	ConfigPath    string    `json:"config_path,omitempty"`
	Detail        string    `json:"detail"`
	StudentEmail  string    `json:"student_email"`
	StudentName   string    `json:"student_name,omitempty"`
	DeviceName    string    `json:"device_name,omitempty"`
	InterfaceName string    `json:"interface_name"`
	TunnelIP      string    `json:"tunnel_ip"`
	TunnelIP6     string    `json:"tunnel_ip6,omitempty"`
	DNSServer     string    `json:"dns_server,omitempty"`
	DNSServer6    string    `json:"dns_server6,omitempty"`
	Gateway       string    `json:"gateway"`
	PortalURL     string    `json:"portal_url"`
	RoutesManaged bool      `json:"routes_managed"`
	CAInstalled   bool      `json:"ca_installed"`
	MTU           int       `json:"mtu,omitempty"`
	LastHandshake time.Time `json:"last_handshake,omitempty"`
	TxBytes       uint64    `json:"tx_bytes"`
	RxBytes       uint64    `json:"rx_bytes"`
	HeartbeatOK   bool      `json:"heartbeat_ok"`
	LastHeartbeat time.Time `json:"last_heartbeat,omitempty"`
	LastError     string    `json:"last_error,omitempty"`
	UpdatedAt     time.Time `json:"updated_at"`
	AgentVersion  string    `json:"agent_version"`
}

// Server serves read-only JSON status snapshots over a Unix domain socket and/or
// loopback HTTP port using a lock-free atomic.Pointer (zero mutexes).
type Server struct {
	socketPath string
	httpAddr   string
	snap       atomic.Pointer[Snapshot]
	unixSrv    *http.Server
	tcpSrv     *http.Server
}

func NewServer(socketPath, httpAddr string) *Server {
	s := &Server{
		socketPath: socketPath,
		httpAddr:   httpAddr,
	}
	s.Update(Snapshot{
		State:        StateConnecting,
		Detail:       "Starting Moderator agent...",
		UpdatedAt:    time.Now().UTC(),
		AgentVersion: "1.0.0",
	})
	return s
}

func (s *Server) Update(snap Snapshot) {
	if snap.UpdatedAt.IsZero() {
		snap.UpdatedAt = time.Now().UTC()
	}
	if snap.AgentVersion == "" {
		snap.AgentVersion = "1.0.0"
	}
	s.snap.Store(&snap)
}

func (s *Server) Current() Snapshot {
	if p := s.snap.Load(); p != nil {
		return *p
	}
	return Snapshot{State: StateInactive, Detail: "Unavailable"}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(s.Current())
	})
	return mux
}

func (s *Server) Start(ctx context.Context) error {
	h := s.Handler()
	if s.socketPath != "" {
		if err := os.MkdirAll(filepath.Dir(s.socketPath), 0o755); err != nil {
			return err
		}
		_ = os.Remove(s.socketPath)
		ln, err := net.Listen("unix", s.socketPath)
		if err != nil {
			return err
		}
		// Readable/connectable by unprivileged desktop users for the tray icon,
		// while exposing strictly read-only GET /status.
		_ = os.Chmod(s.socketPath, 0o666)
		s.unixSrv = &http.Server{Handler: h, ReadHeaderTimeout: 3 * time.Second}
		go func() {
			_ = s.unixSrv.Serve(ln)
		}()
	}

	if s.httpAddr != "" {
		ln, err := net.Listen("tcp", s.httpAddr)
		if err != nil {
			return err
		}
		s.tcpSrv = &http.Server{Handler: h, ReadHeaderTimeout: 3 * time.Second}
		go func() {
			_ = s.tcpSrv.Serve(ln)
		}()
	}

	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()
	return nil
}

func (s *Server) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var errs []error
	if s.unixSrv != nil {
		errs = append(errs, s.unixSrv.Shutdown(ctx))
	}
	if s.tcpSrv != nil {
		errs = append(errs, s.tcpSrv.Shutdown(ctx))
	}
	if s.socketPath != "" {
		_ = os.Remove(s.socketPath)
	}
	return errors.Join(errs...)
}

// Client fetches read-only status snapshots from moderator-agentd.
type Client struct {
	socketPath string
	httpAddr   string
	unixClient *http.Client
	tcpClient  *http.Client
}

func NewClient(socketPath, httpAddr string) *Client {
	c := &Client{
		socketPath: socketPath,
		httpAddr:   httpAddr,
		tcpClient:  &http.Client{Timeout: 1500 * time.Millisecond},
	}
	if socketPath != "" {
		c.unixClient = &http.Client{
			Timeout: 1500 * time.Millisecond,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", socketPath)
				},
			},
		}
	}
	return c
}

func (c *Client) Fetch(ctx context.Context) (Snapshot, error) {
	if c.unixClient != nil {
		if snap, err := fetchJSON(ctx, c.unixClient, "http://unix/status"); err == nil {
			return snap, nil
		}
	}
	if c.httpAddr != "" {
		return fetchJSON(ctx, c.tcpClient, "http://"+c.httpAddr+"/status")
	}
	return Snapshot{State: StateInactive, Detail: "Moderator background service is not running"}, errors.New("agent unreachable")
}

func fetchJSON(ctx context.Context, cli *http.Client, endpoint string) (Snapshot, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return Snapshot{}, err
	}
	resp, err := cli.Do(req)
	if err != nil {
		return Snapshot{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Snapshot{}, errors.New("unexpected status code")
	}
	var snap Snapshot
	if err := json.NewDecoder(resp.Body).Decode(&snap); err != nil {
		return Snapshot{}, err
	}
	return snap, nil
}
