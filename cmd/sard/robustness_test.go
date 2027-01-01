package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("disk failed") }

func runWithin(t *testing.T, args []string, stdin io.Reader, stdout io.Writer) (int, string) {
	t.Helper()
	var stderr bytes.Buffer
	done := make(chan int, 1)
	go func() { done <- run(args, stdin, stdout, &stderr) }()
	select {
	case code := <-done:
		return code, stderr.String()
	case <-time.After(10 * time.Second):
		t.Fatal("sard did not finish")
		return 0, ""
	}
}

// A read error used to be retried for ever, and a cut or damaged capture was
// reported as a complete one.
func TestCaptureErrorsAreReported(t *testing.T) {
	capture := buildTestPCAPNGCapture(t)
	damaged := append([]byte{}, capture...)
	damaged = append(damaged, 6, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 1, 2, 3, 4)
	for name, in := range map[string]io.Reader{
		"read error": io.MultiReader(bytes.NewReader(capture), errReader{}),
		"cut off":    bytes.NewReader(capture[:len(capture)-7]),
		"damaged":    bytes.NewReader(damaged),
	} {
		var out bytes.Buffer
		code, stderr := runWithin(t, []string{"-r", "-", "-report-json"}, in, &out)
		if code != 1 || !strings.Contains(stderr, "ended early") || !strings.Contains(out.String(), `"capture_error"`) {
			t.Errorf("%s: exit %d, stderr %q", name, code, stderr)
		}
		if !strings.Contains(out.String(), `"sni": "app.aether.io"`) {
			t.Errorf("%s: the readable part was not reported", name)
		}
	}
	if code, stderr := runWithin(t, []string{"-r", "-"}, bytes.NewReader(capture), io.Discard); code != 0 || stderr != "" {
		t.Errorf("whole capture: exit %d, stderr %q", code, stderr)
	}
}

type fullDisk struct{}

func (fullDisk) Write([]byte) (int, error) { return 0, errors.New("no space left on device") }

func TestOutputErrorsAreReported(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.pcapng")
	if err := os.WriteFile(path, buildTestPCAPNGCapture(t), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"-r", path}, {"-r", path, "-json"}, {"-r", path, "-report-json"}} {
		if code, stderr := runWithin(t, args, nil, fullDisk{}); code != 1 || !strings.Contains(stderr, "no space left") {
			t.Errorf("%v: exit %d, stderr %q", args, code, stderr)
		}
	}
}

func TestArguments(t *testing.T) {
	for _, c := range []struct {
		args []string
		code int
	}{
		{[]string{"-h"}, 0},
		{[]string{"-r", "a.pcap", "b.pcap"}, 2},
		{[]string{"-r", "a.pcap", "-filter-category", "malware"}, 1},
	} {
		if code, _ := runWithin(t, c.args, nil, io.Discard); code != c.code {
			t.Errorf("%v: exit %d, want %d", c.args, code, c.code)
		}
	}
}

// The SNI is chosen by whoever sent the packet.
func TestTableEscapesControlCharacters(t *testing.T) {
	for in, want := range map[string]string{
		"example.com":     "example.com",
		"münchen.example": "münchen.example",
		"a\x1b[2Jb\nc":    `a\x1b[2Jb\nc`,
		"\u202egpj.exe":   `\u202egpj.exe`,
		"bad\xffutf8":     `bad\xffutf8`,
	} {
		if got := printable(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

// A capture that ends right behind a record header was reported as complete.
func TestCaptureCutBehindRecordHeader(t *testing.T) {
	ng := buildTestPCAPNGCapture(t)
	classic := []byte{0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0}
	record := []byte{1, 0, 0, 0, 0, 0, 0, 0, 60, 0, 0, 0, 60, 0, 0, 0}
	for name, c := range map[string]struct {
		in   []byte
		code int
	}{
		"pcap":              {append(classic[:len(classic):len(classic)], record...), 1},
		"pcapng block":      {append(ng[:len(ng):len(ng)], 6, 0, 0, 0, 120, 0, 0, 0), 1},
		"pcapng section":    {append(ng[:len(ng):len(ng)], 0x0a, 0x0d, 0x0d, 0x0a, 28, 0, 0, 0), 1},
		"pcap, no packets":  {classic, 0},
		"pcapng, all of it": {ng, 0},
	} {
		code, stderr := runWithin(t, []string{"-r", "-", "-report-json"}, bytes.NewReader(c.in), io.Discard)
		if code != c.code || (code == 1) != strings.Contains(stderr, "cut off") {
			t.Errorf("%s: exit %d, stderr %q", name, code, stderr)
		}
	}
}
