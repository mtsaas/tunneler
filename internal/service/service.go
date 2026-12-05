// Package service installs and manages the "tunneler serve" background user
// daemon on macOS (launchd LaunchAgent), Linux (systemd --user), and Windows
// (per-user Task Scheduler).
package service

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	// DarwinLabel is the launchd LaunchAgent label on macOS.
	DarwinLabel = "com.mtsaas.tunneler.serve"
	// LinuxUnit is the systemd user unit name on Linux.
	LinuxUnit = "tunneler-serve.service"
	// WindowsTaskName is the Windows Task Scheduler task name.
	WindowsTaskName = "TunnelerServe"
)

// Spec describes the background daemon configuration to install.
type Spec struct {
	BinaryPath string
	Args       []string
	Env        map[string]string
	LogPath    string
}

// Status reports the current state of the installed background service.
type Status struct {
	Platform   string `json:"platform"`
	Installed  bool   `json:"installed"`
	Running    bool   `json:"running"`
	PID        int    `json:"pid,omitempty"`
	State      string `json:"state,omitempty"`
	ConfigPath string `json:"config_path,omitempty"`
	LogPath    string `json:"log_path,omitempty"`
	BinaryPath string `json:"binary_path,omitempty"`
}

// RenderLaunchdPlist builds the macOS LaunchAgent property list XML for spec.
func RenderLaunchdPlist(label string, spec Spec) ([]byte, error) {
	if label == "" {
		label = DarwinLabel
	}
	if strings.TrimSpace(spec.BinaryPath) == "" {
		return nil, errors.New("binary path is required")
	}
	args := make([]string, 0, 1+len(spec.Args))
	args = append(args, spec.BinaryPath)
	args = append(args, spec.Args...)

	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	b.WriteString(`<plist version="1.0">` + "\n")
	b.WriteString("<dict>\n")
	writePlistKeyString(&b, "Label", label)

	b.WriteString("\t<key>ProgramArguments</key>\n\t<array>\n")
	for _, a := range args {
		b.WriteString("\t\t<string>")
		_ = xml.EscapeText(&b, []byte(a))
		b.WriteString("</string>\n")
	}
	b.WriteString("\t</array>\n")

	if len(spec.Env) > 0 {
		keys := make([]string, 0, len(spec.Env))
		for k := range spec.Env {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		b.WriteString("\t<key>EnvironmentVariables</key>\n\t<dict>\n")
		for _, k := range keys {
			b.WriteString("\t\t<key>")
			_ = xml.EscapeText(&b, []byte(k))
			b.WriteString("</key>\n\t\t<string>")
			_ = xml.EscapeText(&b, []byte(spec.Env[k]))
			b.WriteString("</string>\n")
		}
		b.WriteString("\t</dict>\n")
	}

	b.WriteString("\t<key>RunAtLoad</key>\n\t<true/>\n")
	b.WriteString("\t<key>KeepAlive</key>\n\t<true/>\n")
	b.WriteString("\t<key>ThrottleInterval</key>\n\t<integer>5</integer>\n")

	if spec.LogPath != "" {
		writePlistKeyString(&b, "StandardOutPath", spec.LogPath)
		writePlistKeyString(&b, "StandardErrorPath", spec.LogPath)
	}

	b.WriteString("</dict>\n</plist>\n")
	return b.Bytes(), nil
}

func writePlistKeyString(b *bytes.Buffer, key, val string) {
	b.WriteString("\t<key>")
	_ = xml.EscapeText(b, []byte(key))
	b.WriteString("</key>\n\t<string>")
	_ = xml.EscapeText(b, []byte(val))
	b.WriteString("</string>\n")
}

// RenderSystemdUnit builds a Linux systemd --user service unit for spec.
func RenderSystemdUnit(spec Spec) ([]byte, error) {
	if strings.TrimSpace(spec.BinaryPath) == "" {
		return nil, errors.New("binary path is required")
	}
	parts := make([]string, 0, 1+len(spec.Args))
	parts = append(parts, quoteSystemdArg(spec.BinaryPath))
	for _, a := range spec.Args {
		parts = append(parts, quoteSystemdArg(a))
	}

	var b strings.Builder
	b.WriteString("[Unit]\n")
	b.WriteString("Description=Tunneler Tailnet Auth and MCP Server\n")
	b.WriteString("After=network-online.target\n\n")
	b.WriteString("[Service]\n")
	b.WriteString("Type=simple\n")
	fmt.Fprintf(&b, "ExecStart=%s\n", strings.Join(parts, " "))
	b.WriteString("Restart=always\n")
	b.WriteString("RestartSec=5\n")

	if len(spec.Env) > 0 {
		keys := make([]string, 0, len(spec.Env))
		for k := range spec.Env {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "Environment=%s\n", quoteSystemdArg(k+"="+spec.Env[k]))
		}
	}
	if spec.LogPath != "" {
		fmt.Fprintf(&b, "StandardOutput=append:%s\n", spec.LogPath)
		fmt.Fprintf(&b, "StandardError=append:%s\n", spec.LogPath)
	}
	b.WriteString("\n[Install]\n")
	b.WriteString("WantedBy=default.target\n")
	return []byte(b.String()), nil
}

func quoteSystemdArg(s string) string {
	escaped := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `%`, `%%`).Replace(s)
	return `"` + escaped + `"`
}

// ParseLaunchctlPrint extracts running state and PID from `launchctl print` output.
func ParseLaunchctlPrint(out string) (running bool, pid int, state string) {
	for line := range strings.Lines(out) {
		trimmed := strings.TrimSpace(line)
		if after, ok := strings.CutPrefix(trimmed, "state = "); ok {
			state = strings.TrimSpace(after)
			if state == "running" {
				running = true
			}
		} else if after, ok := strings.CutPrefix(trimmed, "pid = "); ok {
			var n int
			if _, err := fmt.Sscanf(strings.TrimSpace(after), "%d", &n); err == nil && n > 0 {
				pid = n
			}
		}
	}
	return running, pid, state
}

// ParseSystemctlShow extracts running state and PID from `systemctl --user show` output.
func ParseSystemctlShow(out string) (running bool, pid int, state string) {
	for line := range strings.Lines(out) {
		trimmed := strings.TrimSpace(line)
		if after, ok := strings.CutPrefix(trimmed, "ActiveState="); ok {
			state = strings.TrimSpace(after)
			if state == "active" {
				running = true
			}
		} else if after, ok := strings.CutPrefix(trimmed, "MainPID="); ok {
			var n int
			if _, err := fmt.Sscanf(strings.TrimSpace(after), "%d", &n); err == nil && n > 0 {
				pid = n
			}
		}
	}
	return running, pid, state
}

// ParseBinaryFromPlist extracts the first ProgramArguments string from a plist.
func ParseBinaryFromPlist(data []byte) string {
	idx := bytes.Index(data, []byte("<key>ProgramArguments</key>"))
	if idx < 0 {
		return ""
	}
	rest := data[idx:]
	start := bytes.Index(rest, []byte("<string>"))
	if start < 0 {
		return ""
	}
	rest = rest[start+len("<string>"):]
	end := bytes.Index(rest, []byte("</string>"))
	if end < 0 {
		return ""
	}
	return string(rest[:end])
}

// RenderWindowsTaskXML builds a per-user Windows Task Scheduler 1.2 XML
// definition that launches spec headlessly via conhost.exe --headless at user
// logon with no execution time limit, battery-safe settings, and automatic
// restart on failure. When user is non-empty (e.g. "DOMAIN\\alice"), both the
// LogonTrigger and Principal are scoped to that user so standard (non-admin)
// accounts can register the task without elevation.
func RenderWindowsTaskXML(user string, spec Spec) ([]byte, error) {
	if strings.TrimSpace(spec.BinaryPath) == "" {
		return nil, errors.New("binary path is required")
	}

	args := make([]string, 0, 2+len(spec.Args)+2)
	args = append(args, "--headless", quoteWindowsArg(spec.BinaryPath))
	hasLogFile := false
	for _, a := range spec.Args {
		if a == "--log-file" || strings.HasPrefix(a, "--log-file=") {
			hasLogFile = true
		}
		args = append(args, quoteWindowsArg(a))
	}
	if spec.LogPath != "" && !hasLogFile {
		args = append(args, "--log-file", quoteWindowsArg(spec.LogPath))
	}
	argLine := strings.Join(args, " ")

	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">` + "\n")
	b.WriteString("  <RegistrationInfo>\n")
	b.WriteString("    <Description>Tunneler Tailnet Auth and MCP Server</Description>\n")
	b.WriteString("  </RegistrationInfo>\n")
	b.WriteString("  <Triggers>\n")
	b.WriteString("    <LogonTrigger>\n")
	b.WriteString("      <Enabled>true</Enabled>\n")
	if user != "" {
		b.WriteString("      <UserId>")
		_ = xml.EscapeText(&b, []byte(user))
		b.WriteString("</UserId>\n")
	}
	b.WriteString("      <Delay>PT5S</Delay>\n")
	b.WriteString("    </LogonTrigger>\n")
	b.WriteString("  </Triggers>\n")
	b.WriteString("  <Principals>\n")
	b.WriteString("    <Principal id=\"Author\">\n")
	if user != "" {
		b.WriteString("      <UserId>")
		_ = xml.EscapeText(&b, []byte(user))
		b.WriteString("</UserId>\n")
	}
	b.WriteString("      <LogonType>InteractiveToken</LogonType>\n")
	b.WriteString("      <RunLevel>LeastPrivilege</RunLevel>\n")
	b.WriteString("    </Principal>\n")
	b.WriteString("  </Principals>\n")
	b.WriteString("  <Settings>\n")
	b.WriteString("    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n")
	b.WriteString("    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n")
	b.WriteString("    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n")
	b.WriteString("    <AllowHardTerminate>true</AllowHardTerminate>\n")
	b.WriteString("    <StartWhenAvailable>true</StartWhenAvailable>\n")
	b.WriteString("    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\n")
	b.WriteString("    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n")
	b.WriteString("    <Enabled>true</Enabled>\n")
	b.WriteString("    <Hidden>true</Hidden>\n")
	b.WriteString("    <RestartOnFailure>\n")
	b.WriteString("      <Interval>PT1M</Interval>\n")
	b.WriteString("      <Count>999</Count>\n")
	b.WriteString("    </RestartOnFailure>\n")
	b.WriteString("  </Settings>\n")
	b.WriteString("  <Actions Context=\"Author\">\n")
	b.WriteString("    <Exec>\n")
	b.WriteString("      <Command>conhost.exe</Command>\n")
	b.WriteString("      <Arguments>")
	_ = xml.EscapeText(&b, []byte(argLine))
	b.WriteString("</Arguments>\n")
	b.WriteString("    </Exec>\n")
	b.WriteString("  </Actions>\n")
	b.WriteString("</Task>\n")
	return b.Bytes(), nil
}

// quoteWindowsArg quotes an argument for Windows CommandLineToArgvW parsing.
func quoteWindowsArg(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\n\v\"") {
		return s
	}
	var b strings.Builder
	b.WriteByte('"')
	backslashes := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			backslashes++
		case '"':
			for range backslashes*2 + 1 {
				b.WriteByte('\\')
			}
			b.WriteByte('"')
			backslashes = 0
		default:
			for range backslashes {
				b.WriteByte('\\')
			}
			b.WriteByte(s[i])
			backslashes = 0
		}
	}
	for range backslashes * 2 {
		b.WriteByte('\\')
	}
	b.WriteByte('"')
	return b.String()
}

// ParseWindowsTaskBinary extracts the tunneler binary path from a Task
// Scheduler XML document created by RenderWindowsTaskXML.
func ParseWindowsTaskBinary(data []byte) string {
	var doc struct {
		Actions struct {
			Exec struct {
				Command   string `xml:"Command"`
				Arguments string `xml:"Arguments"`
			} `xml:"Exec"`
		} `xml:"Actions"`
	}
	if err := xml.Unmarshal(data, &doc); err != nil {
		return ""
	}
	args := strings.TrimSpace(doc.Actions.Exec.Arguments)
	if after, ok := strings.CutPrefix(args, "--headless"); ok {
		args = strings.TrimSpace(after)
		if strings.HasPrefix(args, `"`) {
			var b strings.Builder
			for i := 1; i < len(args); i++ {
				if args[i] == '"' {
					return b.String()
				}
				if args[i] == '\\' && i+1 < len(args) && (args[i+1] == '"' || args[i+1] == '\\') {
					// Unescape doubled backslashes only when preceding a quote or end.
					j := i
					for j < len(args) && args[j] == '\\' {
						j++
					}
					if j < len(args) && args[j] == '"' {
						count := j - i
						for range count / 2 {
							b.WriteByte('\\')
						}
						if count%2 == 1 {
							b.WriteByte('"')
							i = j
							continue
						}
						return b.String()
					}
				}
				b.WriteByte(args[i])
			}
			return b.String()
		}
		if field, _, _ := strings.Cut(args, " "); field != "" {
			return field
		}
	}
	return strings.TrimSpace(doc.Actions.Exec.Command)
}

// ParseSchtasksList extracts running state from `schtasks /Query /FO LIST` output.
func ParseSchtasksList(out string) (running bool, state string) {
	for line := range strings.Lines(out) {
		trimmed := strings.TrimSpace(line)
		if after, ok := strings.CutPrefix(trimmed, "Status:"); ok {
			state = strings.TrimSpace(after)
			if strings.EqualFold(state, "Running") {
				running = true
			}
		}
	}
	return running, strings.ToLower(state)
}

// ReadLastLines returns the last n lines from path.
func ReadLastLines(path string, n int) ([]string, error) {
	if n <= 0 {
		n = 50
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	ring := make([]string, 0, n)
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	for scanner.Scan() {
		line := scanner.Text()
		if len(ring) < n {
			ring = append(ring, line)
		} else {
			copy(ring, ring[1:])
			ring[n-1] = line
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return ring, nil
}

// TailLogs prints the last n lines from path to w, and if follow is true,
// continues streaming appended bytes until ctx is cancelled.
func TailLogs(ctx context.Context, path string, n int, follow bool, w io.Writer) error {
	lines, err := ReadLastLines(path, n)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !follow {
			return fmt.Errorf("no log file yet at %s", path)
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	for _, l := range lines {
		if _, err := fmt.Fprintln(w, l); err != nil {
			return err
		}
	}
	if !follow {
		return nil
	}

	var offset int64
	if info, err := os.Stat(path); err == nil {
		offset = info.Size()
	}
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			info, err := os.Stat(path)
			if err != nil {
				continue
			}
			if info.Size() < offset {
				offset = 0 // log rotated/truncated
			}
			if info.Size() == offset {
				continue
			}
			f, err := os.Open(path)
			if err != nil {
				continue
			}
			if _, err := f.Seek(offset, io.SeekStart); err == nil {
				copied, _ := io.Copy(w, f)
				offset += copied
			}
			f.Close()
		}
	}
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".tunneler-svc-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := f.Chmod(perm); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
