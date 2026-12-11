// Package tunnel isolates github.com/tailscale/tailcat behind internal
// abstractions for ephemeral remote diagnostic tunnels.
package tunnel

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"tailscale.com/types/key"
)

// GenerateKeyFile generates a new WireGuard node private key, writes it to
// path with 0600 permissions (failing if the file already exists), and returns
// its public nodekey string and short SHA-256 fingerprint.
func GenerateKeyFile(path string) (pubKey string, fingerprint string, err error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", "", errors.New("key output path is required")
	}

	priv := key.NewNode()
	privText, err := priv.MarshalText()
	if err != nil {
		return "", "", fmt.Errorf("marshal node private key: %w", err)
	}

	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", "", fmt.Errorf("create key directory %q: %w", dir, err)
		}
	}

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", "", fmt.Errorf("create key file %q: %w", path, err)
	}
	if _, err := f.Write(append(privText, '\n')); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return "", "", fmt.Errorf("write key file %q: %w", path, err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return "", "", fmt.Errorf("close key file %q: %w", path, err)
	}

	pubKey = priv.Public().String()
	return pubKey, Fingerprint(pubKey), nil
}

// LoadKeyFile reads and validates a node private key file created by
// GenerateKeyFile, returning the trimmed private key text and corresponding
// public nodekey string.
func LoadKeyFile(path string) (privKey string, pubKey string, err error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", "", errors.New("key file path is required")
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return "", "", fmt.Errorf("read key file %q: %w", path, err)
	}

	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return "", "", fmt.Errorf("key file %q is empty", path)
	}

	var priv key.NodePrivate
	if err := priv.UnmarshalText([]byte(trimmed)); err != nil {
		return "", "", fmt.Errorf("parse key file %q: invalid node private key", path)
	}
	if priv.IsZero() {
		return "", "", fmt.Errorf("parse key file %q: zero node private key", path)
	}

	return trimmed, priv.Public().String(), nil
}

// ValidatePublicKey validates a "nodekey:..." public key string and returns its
// canonical text representation.
func ValidatePublicKey(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("allow key cannot be empty")
	}

	var pub key.NodePublic
	if err := pub.UnmarshalText([]byte(trimmed)); err != nil {
		return "", fmt.Errorf("invalid node public key %q: %w", trimmed, err)
	}
	if pub.IsZero() {
		return "", fmt.Errorf("invalid zero node public key %q", trimmed)
	}
	return pub.String(), nil
}

// UnknownFingerprint is the audit sentinel used when a peer public key is unavailable.
const UnknownFingerprint = "sha256:unknown"

// Fingerprint returns a stable short SHA-256 fingerprint for a node public key
// suitable for live terminal audit logs.
func Fingerprint(nodeKey string) string {
	trimmed := strings.TrimSpace(nodeKey)
	if trimmed == "" {
		return UnknownFingerprint
	}
	sum := sha256.Sum256([]byte(trimmed))
	return "sha256:" + hex.EncodeToString(sum[:6])
}
