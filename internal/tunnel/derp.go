package tunnel

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"tailscale.com/tailcfg"
)

const (
	// DefaultDERPHost is the self-hosted Mopheus DERP relay hostname.
	DefaultDERPHost = "derp.mopheus.ai"

	// DefaultDERPPort is the default HTTPS port for DERP relays.
	DefaultDERPPort = 443

	// DefaultSTUNPort is the default UDP STUN port for DERP relays.
	DefaultSTUNPort = 3478

	// DefaultRegionID is the synthetic region ID used for the pinned DERP relay.
	DefaultRegionID int64 = 900

	// DefaultRegionCode is the short region code for the pinned Mopheus relay.
	DefaultRegionCode = "mopheus"
)

// DERPConfig describes the pinned DERP relay injected into tailcat.Server.Region
// so tunnel startup never fetches tailcat.dev/derpmap.json.
type DERPConfig struct {
	HostName         string
	IPv4             string
	IPv6             string
	DERPPort         int
	STUNPort         int
	RegionID         int64
	RegionCode       string
	RegionName       string
	InsecureForTests bool
}

// ParseDERPHost parses a --derp-host flag value ("host" or "host:port") into a
// pinned DERPConfig. An empty value defaults to DefaultDERPHost.
func ParseDERPHost(raw string) (DERPConfig, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		trimmed = DefaultDERPHost
	}
	if strings.Contains(trimmed, "://") || strings.Contains(trimmed, "/") {
		return DERPConfig{}, fmt.Errorf("invalid --derp-host %q: provide hostname or host:port without scheme or path", raw)
	}

	host := trimmed
	port := DefaultDERPPort
	if strings.Contains(trimmed, ":") {
		h, pStr, err := net.SplitHostPort(trimmed)
		if err != nil {
			return DERPConfig{}, fmt.Errorf("invalid --derp-host %q: %w", raw, err)
		}
		p, err := strconv.Atoi(pStr)
		if err != nil || p < 1 || p > 65535 {
			return DERPConfig{}, fmt.Errorf("invalid --derp-host %q: port must be between 1 and 65535", raw)
		}
		host = h
		port = p
	}

	host = strings.TrimSpace(host)
	if host == "" {
		return DERPConfig{}, errors.New("invalid --derp-host: hostname cannot be empty")
	}

	return DERPConfig{
		HostName:   host,
		DERPPort:   port,
		STUNPort:   DefaultSTUNPort,
		RegionID:   DefaultRegionID,
		RegionCode: DefaultRegionCode,
		RegionName: host,
	}, nil
}

func (c DERPConfig) toDERPRegion() (*tailcfg.DERPRegion, error) {
	host := strings.TrimSpace(c.HostName)
	if host == "" {
		return nil, errors.New("DERP host name is required")
	}
	regionID := c.RegionID
	if regionID <= 0 {
		regionID = DefaultRegionID
	}
	regionCode := c.RegionCode
	if regionCode == "" {
		regionCode = DefaultRegionCode
	}
	regionName := c.RegionName
	if regionName == "" {
		regionName = host
	}
	derpPort := c.DERPPort
	if derpPort == 0 {
		derpPort = DefaultDERPPort
	}
	if derpPort < 1 || derpPort > 65535 {
		return nil, fmt.Errorf("invalid DERP port %d", derpPort)
	}
	stunPort := c.STUNPort
	if stunPort == 0 {
		stunPort = DefaultSTUNPort
	}
	if stunPort < -1 || stunPort > 65535 {
		return nil, fmt.Errorf("invalid STUN port %d", stunPort)
	}

	return &tailcfg.DERPRegion{
		RegionID:   tailcfg.DERPRegionID(regionID),
		RegionCode: regionCode,
		RegionName: regionName,
		Nodes: []*tailcfg.DERPNode{
			{
				Name:             fmt.Sprintf("%da", regionID),
				RegionID:         tailcfg.DERPRegionID(regionID),
				HostName:         host,
				IPv4:             c.IPv4,
				IPv6:             c.IPv6,
				DERPPort:         derpPort,
				STUNPort:         stunPort,
				InsecureForTests: c.InsecureForTests,
			},
		},
	}, nil
}
