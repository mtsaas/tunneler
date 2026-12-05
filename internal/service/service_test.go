package service

import (
	"bytes"
	"context"
	"encoding/xml"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestRenderLaunchdPlist(t *testing.T) {
	spec := Spec{
		BinaryPath: "/usr/local/bin/tunneler",
		Args:       []string{"serve", "--no-interactive", "--listen", "100.64.0.1:41920"},
		Env: map[string]string{
			"PATH": "/opt/homebrew/bin:/usr/bin",
			"HOME": "/Users/alice&bob",
		},
		LogPath: "/Users/alice&bob/Library/Logs/tunneler/serve.log",
	}

	data, err := RenderLaunchdPlist("", spec)
	if err != nil {
		t.Fatalf("RenderLaunchdPlist: %v", err)
	}
	// Verify valid XML.
	dec := xml.NewDecoder(bytes.NewReader(data))
	for {
		_, err := dec.Token()
		if err != nil {
			if err.Error() == "EOF" {
				break
			}
			t.Fatalf("rendered plist is not valid XML: %v\n%s", err, data)
		}
	}

	s := string(data)
	for _, want := range []string{
		"<string>" + DarwinLabel + "</string>",
		"<string>/usr/local/bin/tunneler</string>",
		"<string>serve</string>",
		"<string>--no-interactive</string>",
		"<key>EnvironmentVariables</key>",
		"<string>/Users/alice&amp;bob</string>",
		"<key>RunAtLoad</key>\n\t<true/>",
		"<key>KeepAlive</key>\n\t<true/>",
		"<key>ThrottleInterval</key>\n\t<integer>5</integer>",
		"<key>StandardOutPath</key>",
		"<key>StandardErrorPath</key>",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("plist missing %q:\n%s", want, s)
		}
	}

	if got := ParseBinaryFromPlist(data); got != "/usr/local/bin/tunneler" {
		t.Errorf("ParseBinaryFromPlist = %q, want /usr/local/bin/tunneler", got)
	}
	if got := ParseBinaryFromPlist([]byte("<plist></plist>")); got != "" {
		t.Errorf("ParseBinaryFromPlist(empty) = %q, want empty", got)
	}

	if _, err := RenderLaunchdPlist("", Spec{}); err == nil {
		t.Error("expected error when BinaryPath is empty")
	}
}

func TestRenderSystemdUnit(t *testing.T) {
	spec := Spec{
		BinaryPath: `/home/alice/bin/tunneler`,
		Args:       []string{"serve", "--no-interactive", "--listen", "100.64.0.1:41920"},
		Env: map[string]string{
			"HOME": "/home/alice",
			"PATH": `/home/alice/bin:/usr/bin`,
			"NOTE": `100% "ready"\ok`,
		},
		LogPath: "/home/alice/.local/state/tunneler/serve.log",
	}

	data, err := RenderSystemdUnit(spec)
	if err != nil {
		t.Fatalf("RenderSystemdUnit: %v", err)
	}
	s := string(data)
	for _, want := range []string{
		`ExecStart="/home/alice/bin/tunneler" "serve" "--no-interactive" "--listen" "100.64.0.1:41920"`,
		`Restart=always`,
		`RestartSec=5`,
		`Environment="HOME=/home/alice"`,
		`Environment="NOTE=100%% \"ready\"\\ok"`,
		`Environment="PATH=/home/alice/bin:/usr/bin"`,
		`StandardOutput=append:/home/alice/.local/state/tunneler/serve.log`,
		`StandardError=append:/home/alice/.local/state/tunneler/serve.log`,
		`WantedBy=default.target`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("unit missing %q:\n%s", want, s)
		}
	}

	if _, err := RenderSystemdUnit(Spec{}); err == nil {
		t.Error("expected error when BinaryPath is empty")
	}
}

func TestParseLaunchctlPrint(t *testing.T) {
	sample := `gui/501/com.mtsaas.tunneler.serve = {
	active count = 1
	state = running
	pid = 42911
	runs = 2
}`
	running, pid, state := ParseLaunchctlPrint(sample)
	if !running || pid != 42911 || state != "running" {
		t.Fatalf("got (%v, %d, %q), want (true, 42911, running)", running, pid, state)
	}

	stopped := `gui/501/com.mtsaas.tunneler.serve = {
	state = not running
}`
	running, pid, state = ParseLaunchctlPrint(stopped)
	if running || pid != 0 || state != "not running" {
		t.Fatalf("got (%v, %d, %q), want (false, 0, not running)", running, pid, state)
	}
}

func TestParseSystemctlShow(t *testing.T) {
	running, pid, state := ParseSystemctlShow("ActiveState=active\nMainPID=12345\n")
	if !running || pid != 12345 || state != "active" {
		t.Fatalf("got (%v, %d, %q), want (true, 12345, active)", running, pid, state)
	}

	running, pid, state = ParseSystemctlShow("ActiveState=inactive\nMainPID=0\n")
	if running || pid != 0 || state != "inactive" {
		t.Fatalf("got (%v, %d, %q), want (false, 0, inactive)", running, pid, state)
	}
}

func TestReadLastLinesAndTailLogs(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "serve.log")

	// Non-follow on missing file fails clearly.
	var buf bytes.Buffer
	if err := TailLogs(t.Context(), logPath, 10, false, &buf); err == nil {
		t.Fatal("expected error when log file does not exist and follow=false")
	}

	if err := os.WriteFile(logPath, []byte("line1\nline2\nline3\nline4\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := ReadLastLines(logPath, 2)
	if err != nil {
		t.Fatalf("ReadLastLines: %v", err)
	}
	if !slices.Equal(got, []string{"line3", "line4"}) {
		t.Fatalf("ReadLastLines = %v, want [line3 line4]", got)
	}

	buf.Reset()
	if err := TailLogs(t.Context(), logPath, 2, false, &buf); err != nil {
		t.Fatalf("TailLogs(follow=false): %v", err)
	}
	if buf.String() != "line3\nline4\n" {
		t.Fatalf("TailLogs output = %q, want %q", buf.String(), "line3\nline4\n")
	}

	// Follow mode captures appended lines and exits cleanly on cancel.
	buf.Reset()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- TailLogs(ctx, logPath, 1, true, &buf)
	}()

	time.Sleep(100 * time.Millisecond)
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("line5\n")
	f.Close()

	time.Sleep(400 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("TailLogs(follow=true): %v", err)
	}
	if !strings.Contains(buf.String(), "line4\n") || !strings.Contains(buf.String(), "line5\n") {
		t.Fatalf("TailLogs(follow=true) output = %q, want line4 and line5", buf.String())
	}
}

func TestRenderWindowsTaskXML(t *testing.T) {
	spec := Spec{
		BinaryPath: `C:\Users\Alice Smith\go\bin\tunneler.exe`,
		Args:       []string{"serve", "--no-interactive", "--listen", "100.64.0.1:41920"},
		LogPath:    `C:\Users\Alice Smith\AppData\Local\tunneler\serve.log`,
	}

	data, err := RenderWindowsTaskXML(`CORP\alice&bob`, spec)
	if err != nil {
		t.Fatalf("RenderWindowsTaskXML: %v", err)
	}
	// Verify valid XML.
	dec := xml.NewDecoder(bytes.NewReader(data))
	for {
		_, err := dec.Token()
		if err != nil {
			if err.Error() == "EOF" {
				break
			}
			t.Fatalf("rendered task XML is not valid XML: %v\n%s", err, data)
		}
	}

	s := string(data)
	for _, want := range []string{
		`<UserId>CORP\alice&amp;bob</UserId>`,
		`<LogonType>InteractiveToken</LogonType>`,
		`<RunLevel>LeastPrivilege</RunLevel>`,
		`<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>`,
		`<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>`,
		`<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>`,
		`<Hidden>true</Hidden>`,
		`<Interval>PT1M</Interval>`,
		`<Command>conhost.exe</Command>`,
		`--headless &#34;C:\Users\Alice Smith\go\bin\tunneler.exe&#34; serve --no-interactive --listen 100.64.0.1:41920 --log-file &#34;C:\Users\Alice Smith\AppData\Local\tunneler\serve.log&#34;`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("task XML missing %q:\n%s", want, s)
		}
	}

	if got := ParseWindowsTaskBinary(data); got != spec.BinaryPath {
		t.Errorf("ParseWindowsTaskBinary = %q, want %q", got, spec.BinaryPath)
	}

	// Unquoted binary path (no spaces) also parses cleanly.
	simpleData, err := RenderWindowsTaskXML("", Spec{
		BinaryPath: `C:\bin\tunneler.exe`,
		Args:       []string{"serve", "--no-interactive"},
	})
	if err != nil {
		t.Fatalf("RenderWindowsTaskXML(simple): %v", err)
	}
	if got := ParseWindowsTaskBinary(simpleData); got != `C:\bin\tunneler.exe` {
		t.Errorf("ParseWindowsTaskBinary(simple) = %q, want C:\\bin\\tunneler.exe", got)
	}

	if _, err := RenderWindowsTaskXML("", Spec{}); err == nil {
		t.Error("expected error when BinaryPath is empty")
	}
}

func TestParseSchtasksList(t *testing.T) {
	runningOut := "Folder: \\\nHostName:      WORKSTATION\nTaskName:      \\TunnelerServe\nNext Run Time: N/A\nStatus:        Running\nLogon Mode:    Interactive only\n"
	running, state := ParseSchtasksList(runningOut)
	if !running || state != "running" {
		t.Fatalf("got (%v, %q), want (true, running)", running, state)
	}

	readyOut := "TaskName: \\TunnelerServe\nStatus:   Ready\n"
	running, state = ParseSchtasksList(readyOut)
	if running || state != "ready" {
		t.Fatalf("got (%v, %q), want (false, ready)", running, state)
	}
}
