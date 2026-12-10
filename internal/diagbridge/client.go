package diagbridge

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// DialFunc dials a TCP port over the remote diagnostic tunnel.
type DialFunc func(ctx context.Context, port uint16) (net.Conn, error)

// LogsQuery configures parameters sent to GET /v1/logs.
type LogsQuery struct {
	Source string
	Lines  int
	Since  string
	Level  string
}

// Client queries a remote diagbridge.Server over a tunnel DialFunc.
type Client struct {
	httpClient *http.Client
}

// NewClient returns a diagbridge HTTP client routed through dial on Port 8080.
func NewClient(dial DialFunc) *Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dial(ctx, Port)
		},
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: 45 * time.Second,
	}
	return &Client{
		httpClient: &http.Client{Transport: tr},
	}
}

// Snapshot fetches raw v1 JSON from GET /v1/snapshot.
func (c *Client) Snapshot(ctx context.Context) ([]byte, error) {
	return c.getBytes(ctx, "http://mopheus-support.tunnel/v1/snapshot")
}

// Logs fetches raw v1 JSON from GET /v1/logs with the given allowlisted filters.
func (c *Client) Logs(ctx context.Context, q LogsQuery) ([]byte, error) {
	vals := url.Values{}
	if q.Source != "" {
		vals.Set("source", q.Source)
	}
	if q.Lines > 0 {
		vals.Set("lines", strconv.Itoa(q.Lines))
	}
	if q.Since != "" {
		vals.Set("since", q.Since)
	}
	if q.Level != "" {
		vals.Set("level", q.Level)
	}
	endpoint := "http://mopheus-support.tunnel/v1/logs"
	if encoded := vals.Encode(); encoded != "" {
		endpoint += "?" + encoded
	}
	return c.getBytes(ctx, endpoint)
}

// Bundle downloads the sanitized tar.gz diagnostic archive from GET /v1/bundle into dst.
func (c *Client) Bundle(ctx context.Context, dst io.Writer) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://mopheus-support.tunnel/v1/bundle", nil)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return readRemoteError(resp)
	}
	_, err = io.Copy(dst, resp.Body)
	return err
}

func (c *Client) getBytes(ctx context.Context, endpoint string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, readRemoteError(resp)
	}
	return io.ReadAll(resp.Body)
}

func readRemoteError(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	var payload errorPayload
	if err := json.Unmarshal(body, &payload); err == nil && (payload.Code != "" || payload.Error != "") {
		if payload.Code != "" {
			return fmt.Errorf("remote diagnostic error (%d %s): %s", resp.StatusCode, payload.Code, payload.Error)
		}
		return fmt.Errorf("remote diagnostic error (%d): %s", resp.StatusCode, payload.Error)
	}
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		trimmed = resp.Status
	}
	return fmt.Errorf("remote diagnostic request failed (%d): %s", resp.StatusCode, trimmed)
}
