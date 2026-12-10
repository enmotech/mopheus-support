package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
)

type snapshotView struct {
	SchemaVersion string `json:"schemaVersion"`
	Mode          string `json:"mode"`
	CollectedAt   string `json:"collectedAt"`
	CLIVersion    string `json:"cliVersion"`
	OS            string `json:"os"`
	Arch          string `json:"arch"`
	Profile       string `json:"profile"`
	DaemonHealth  struct {
		Status string `json:"status"`
	} `json:"daemonHealth"`
	Systemd struct {
		Managed       bool   `json:"managed"`
		Status        string `json:"status"`
		JournalStatus string `json:"journalStatus"`
	} `json:"systemd"`
	Sandbox struct {
		Supported      bool   `json:"supported"`
		BwrapAvailable bool   `json:"bwrapAvailable"`
		BwrapPath      string `json:"bwrapPath"`
	} `json:"sandbox"`
	Cgroup struct {
		Supported bool   `json:"supported"`
		Version   string `json:"version"`
		V2Mounted bool   `json:"v2Mounted"`
	} `json:"cgroup"`
}

func formatSnapshotTable(w io.Writer, raw []byte) error {
	var v snapshotView
	if err := json.Unmarshal(raw, &v); err != nil {
		return fmt.Errorf("decode snapshot JSON: %w", err)
	}

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "FIELD\tVALUE")
	_, _ = fmt.Fprintf(tw, "schemaVersion\t%s\n", nonEmpty(v.SchemaVersion, "-"))
	_, _ = fmt.Fprintf(tw, "mode\t%s\n", nonEmpty(v.Mode, "-"))
	_, _ = fmt.Fprintf(tw, "collectedAt\t%s\n", nonEmpty(v.CollectedAt, "-"))
	_, _ = fmt.Fprintf(tw, "cliVersion\t%s\n", nonEmpty(v.CLIVersion, "-"))
	_, _ = fmt.Fprintf(tw, "platform\t%s/%s\n", nonEmpty(v.OS, "-"), nonEmpty(v.Arch, "-"))
	_, _ = fmt.Fprintf(tw, "profile\t%s\n", nonEmpty(v.Profile, "-"))
	_, _ = fmt.Fprintf(tw, "daemonHealth\t%s\n", nonEmpty(v.DaemonHealth.Status, "-"))
	_, _ = fmt.Fprintf(tw, "systemd\t%s (managed=%t, journal=%s)\n", nonEmpty(v.Systemd.Status, "-"), v.Systemd.Managed, nonEmpty(v.Systemd.JournalStatus, "-"))
	_, _ = fmt.Fprintf(tw, "sandbox\tsupported=%t bwrap=%t (%s)\n", v.Sandbox.Supported, v.Sandbox.BwrapAvailable, nonEmpty(v.Sandbox.BwrapPath, "-"))
	_, _ = fmt.Fprintf(tw, "cgroup\tsupported=%t version=%s v2Mounted=%t\n", v.Cgroup.Supported, nonEmpty(v.Cgroup.Version, "-"), v.Cgroup.V2Mounted)
	return tw.Flush()
}

type logsView struct {
	SchemaVersion string            `json:"schemaVersion"`
	Mode          string            `json:"mode"`
	Source        string            `json:"source"`
	LogFile       string            `json:"logFile"`
	TotalLines    int               `json:"totalLines"`
	Truncated     bool              `json:"truncated"`
	Entries       []json.RawMessage `json:"entries"`
}

func formatLogsTable(w io.Writer, raw []byte) error {
	var v logsView
	if err := json.Unmarshal(raw, &v); err != nil {
		return fmt.Errorf("decode logs JSON: %w", err)
	}

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintf(tw, "SOURCE\t%s\tFILE\t%s\tLINES\t%d\tTRUNCATED\t%t\n",
		nonEmpty(v.Source, "-"), nonEmpty(v.LogFile, "-"), v.TotalLines, v.Truncated)
	if err := tw.Flush(); err != nil {
		return err
	}

	if len(v.Entries) == 0 {
		_, _ = fmt.Fprintln(w, "(no log entries)")
		return nil
	}

	for _, entry := range v.Entries {
		var str string
		if err := json.Unmarshal(entry, &str); err == nil {
			_, _ = fmt.Fprintln(w, str)
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal(entry, &obj); err == nil {
			ts := firstString(obj, "time", "ts", "timestamp")
			lvl := firstString(obj, "level", "lvl")
			msg := firstString(obj, "msg", "message", "raw")
			if ts != "" || lvl != "" || msg != "" {
				_, _ = fmt.Fprintf(w, "%s\t%s\t%s\n", nonEmpty(ts, "-"), nonEmpty(strings.ToUpper(lvl), "-"), msg)
				continue
			}
		}
		_, _ = fmt.Fprintln(w, strings.TrimSpace(string(entry)))
	}
	return nil
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok && s != "" {
				return s
			}
		}
	}
	return ""
}

func nonEmpty(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}
