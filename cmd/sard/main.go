package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/omakasekim/Sard/pkg/ja4"
)

const version = "0.5.0"

type JSONEvent struct {
	EventType          string                `json:"event_type"`
	Timestamp          string                `json:"timestamp"`
	Src                string                `json:"src"`
	Dst                string                `json:"dst"`
	Protocol           string                `json:"protocol"`
	SNI                string                `json:"sni,omitempty"`
	ALPN               string                `json:"alpn,omitempty"`
	TLSVersion         string                `json:"tls_version,omitempty"`
	SelectedCipher     string                `json:"selected_cipher,omitempty"`
	KeyExchange        string                `json:"key_exchange,omitempty"`
	KeyExchangeKind    ja4.KeyExchangeKind   `json:"key_exchange_kind,omitempty"`
	PostQuantum        *bool                 `json:"post_quantum,omitempty"`
	KeySharesOffered   []string              `json:"key_shares_offered,omitempty"`
	PostQuantumOffered *bool                 `json:"post_quantum_offered,omitempty"`
	JA4                string                `json:"ja4,omitempty"`
	JA4S               string                `json:"ja4s,omitempty"`
	JA4X               string                `json:"ja4x,omitempty"`
	CertSubjectCN      string                `json:"cert_subject_cn,omitempty"`
	CertSelfSigned     bool                  `json:"cert_self_signed,omitempty"`
	HandshakeRTTMs     float64               `json:"handshake_rtt_ms,omitempty"`
	AppName            string                `json:"app_name,omitempty"`
	Category           ja4.SignatureCategory `json:"category,omitempty"`
	ThreatScore        int                   `json:"threat_score,omitempty"`
	ThreatReasons      []string              `json:"threat_reasons,omitempty"`
	ShannonEntropy     float64               `json:"entropy,omitempty"`
	Jitter             float64               `json:"jitter,omitempty"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sard", flag.ContinueOnError)
	fs.SetOutput(stderr)

	pcapPath := fs.String("r", "", "Path to PCAP or PCAP-NG capture file (use '-' for stdin)")
	mode := fs.String("mode", "fast", "Analysis procedure: 'fast' (wire-speed streaming) or 'deep' (stateful forensics, jitter & entropy)")
	jsonOutput := fs.Bool("json", false, "Output TLS handshake events as structured JSON Lines (NDJSON)")
	reportJSON := fs.Bool("report-json", false, "Output a single structured JSON forensic summary report")
	alertOnly := fs.Bool("alert", false, "Only emit events/sessions with positive threat detections")
	sigsPath := fs.String("sigs", "", "Path to custom JSON JA4/JA4S/JA4X signature database")
	filterSNI := fs.String("filter-sni", "", "Filter output by SNI substring")
	filterJA4 := fs.String("filter-ja4", "", "Filter output by JA4 fingerprint prefix")
	filterJA4S := fs.String("filter-ja4s", "", "Filter output by JA4S fingerprint prefix")
	filterCategory := fs.String("filter-category", "", "Filter output by matched signature category (benign, tool, scanner, suspicious, malicious)")
	filterPQ := fs.String("filter-pq", "", "Filter by negotiated key exchange: 'yes' (post-quantum), 'no' (classical) or 'declined' (classical although the client offered post-quantum). Keeps ServerHello events and sessions only")
	showVersion := fs.Bool("version", false, "Print engine version and exit")

	fs.Usage = func() {
		fmt.Fprintf(stderr, "Sard v%s - Zero-Dependency TLS JA4/JA4S/JA4X & PCAP/PCAP-NG Forensics Engine\n\n", version)
		fmt.Fprintf(stderr, "Usage: sard [options] -r <capture.pcap|capture.pcapng>\n\n")
		fmt.Fprintf(stderr, "Options:\n")
		fs.PrintDefaults()
		fmt.Fprintf(stderr, "\nDual Procedures:\n")
		fmt.Fprintf(stderr, "  --mode=fast   Streaming TLS dissection, TCP handshake reassembly, and signature matching.\n")
		fmt.Fprintf(stderr, "  --mode=deep   Full stateful forensics with jitter, beacon detection, and Shannon entropy.\n")
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "Error: unexpected argument %q (use -r <file>)\n", fs.Arg(0))
		return 2
	}

	if *showVersion {
		fmt.Fprintf(stdout, "Sard %s (Aether Systems & Research Lab)\n", version)
		return 0
	}

	if *mode != "fast" && *mode != "deep" {
		fmt.Fprintf(stderr, "Error: invalid --mode %q (expected 'fast' or 'deep')\n", *mode)
		return 1
	}

	switch *filterPQ {
	case "", "yes", "no", "declined":
	default:
		fmt.Fprintf(stderr, "Error: invalid -filter-pq %q (expected 'yes', 'no' or 'declined')\n", *filterPQ)
		return 1
	}

	switch ja4.SignatureCategory(strings.ToLower(*filterCategory)) {
	case "", ja4.CategoryBenign, ja4.CategoryTool, ja4.CategoryScanner, ja4.CategorySuspicious, ja4.CategoryMalicious:
	default:
		fmt.Fprintf(stderr, "Error: invalid -filter-category %q (expected benign, tool, scanner, suspicious or malicious)\n", *filterCategory)
		return 1
	}

	if *pcapPath == "" {
		fs.Usage()
		return 1
	}

	sigDB := ja4.DefaultSignatureDB()
	if *sigsPath != "" {
		if _, err := sigDB.LoadJSONFile(*sigsPath); err != nil {
			fmt.Fprintf(stderr, "Error loading signature database %s: %v\n", *sigsPath, err)
			return 1
		}
	}

	var reader io.Reader
	if *pcapPath == "-" {
		reader = stdin
	} else {
		f, err := os.Open(*pcapPath)
		if err != nil {
			fmt.Fprintf(stderr, "Error opening capture file: %v\n", err)
			return 1
		}
		defer f.Close()
		reader = f
	}

	pcapReader, err := ja4.NewPCAPReader(bufio.NewReaderSize(reader, 256<<10))
	if err != nil {
		fmt.Fprintf(stderr, "Error parsing capture stream: %v\n", err)
		return 1
	}

	engine := ja4.NewForensicsEngineWithSignatures(*mode, sigDB)
	start := time.Now()

	var packetCount uint64
	var chCount uint64
	var shCount uint64
	var certCount uint64
	var threatCount uint64

	// Output is buffered. A capture on stdin may be live, so there each event is
	// flushed at once.
	out := bufio.NewWriterSize(stdout, 64<<10)
	live := *pcapPath == "-"
	finish := func(code int) int {
		if err := out.Flush(); err != nil {
			fmt.Fprintf(stderr, "Error writing output: %v\n", err)
			return 1
		}
		return code
	}

	tabular := !*jsonOutput && !*reportJSON
	if tabular {
		fmt.Fprintf(out, "Sard v%s starting [%s mode, %s format, %d signatures] on %s\n",
			version, *mode, strings.ToUpper(pcapReader.Format), sigDB.Count(), *pcapPath)
		fmt.Fprintf(out, "%-16s %-5s %-22s %-22s %-24s %-36s %s\n",
			"TIMESTAMP", "TYPE", "SOURCE", "DESTINATION", "SNI / CN", "FINGERPRINT", "STATUS")
		fmt.Fprintln(out, strings.Repeat("-", 155))
	}

	var captureErr error
	for {
		pkt, err := pcapReader.NextPacket()
		if err == io.EOF {
			break
		}
		if err != nil {
			// Past a damaged record the position in the file is unknown, so
			// reading on would only produce garbage.
			captureErr = err
			if err == io.ErrUnexpectedEOF {
				captureErr = errors.New("the file is cut off in the middle of a packet")
			}
			break
		}

		packetCount++
		_, events := engine.ProcessPacketEvent(pkt)

		for _, ev := range events {
			switch ev.Type {
			case ja4.EventClientHello:
				chCount++
			case ja4.EventServerHello:
				shCount++
			case ja4.EventCertificate:
				certCount++
			}

			if !matchesFilters(ev, *filterSNI, *filterJA4, *filterJA4S, *filterCategory, *alertOnly) || !matchesPQ(ev.PostQuantum, ev.PostQuantumOffered, *filterPQ) {
				continue
			}

			if ev.ThreatScore > 0 {
				threatCount++
			}

			if *reportJSON {
				continue
			}

			if *jsonOutput {
				outEvt := JSONEvent{
					EventType:          string(ev.Type),
					Timestamp:          formatEventTimeRFC3339(ev.Timestamp),
					Src:                ev.Src,
					Dst:                ev.Dst,
					Protocol:           ev.Protocol,
					SNI:                ev.SNI,
					ALPN:               ev.ALPN,
					TLSVersion:         ev.TLSVersion,
					SelectedCipher:     ev.SelectedCipher,
					KeyExchange:        ev.KeyExchange,
					KeyExchangeKind:    ev.KeyExchangeKind,
					PostQuantum:        ev.PostQuantum,
					KeySharesOffered:   ev.KeySharesOffered,
					PostQuantumOffered: ev.PostQuantumOffered,
					JA4:                ev.JA4,
					JA4S:               ev.JA4S,
					JA4X:               ev.JA4X,
					CertSubjectCN:      ev.CertSubjectCN,
					CertSelfSigned:     ev.CertSelfSigned,
					HandshakeRTTMs:     ev.HandshakeRTTMs,
					AppName:            ev.AppName,
					Category:           ev.Category,
					ThreatScore:        ev.ThreatScore,
					ThreatReasons:      ev.ThreatReasons,
					ShannonEntropy:     ev.ShannonEntropy,
					Jitter:             ev.Jitter,
				}
				line, _ := json.Marshal(outEvt)
				fmt.Fprintln(out, string(line))
			} else {
				printTabularEvent(out, ev)
			}
		}
		if live && len(events) > 0 {
			if err := out.Flush(); err != nil {
				break // finish reports it
			}
		}
	}

	elapsed := time.Since(start)
	exitCode := 0
	if captureErr != nil {
		fmt.Fprintf(stderr, "Error: capture ended early after %d TCP packets: %v\n", packetCount, captureErr)
		exitCode = 1
	}
	for link, n := range pcapReader.Unsupported {
		fmt.Fprintf(stderr, "Warning: skipped %d frames with unsupported link-layer type %d\n", n, link)
	}

	if *reportJSON {
		report := engine.GenerateReport(pcapReader.Format, elapsed)
		filterReport(report, *filterSNI, *filterJA4, *filterJA4S, *filterCategory, *alertOnly, *filterPQ)
		if captureErr != nil {
			report.CaptureError = captureErr.Error()
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(stderr, "Error encoding JSON report: %v\n", err)
			return 1
		}
		return finish(exitCode)
	}

	if tabular {
		fmt.Fprintln(out, strings.Repeat("-", 155))
		rate := float64(packetCount) / elapsed.Seconds()
		if elapsed.Seconds() == 0 {
			rate = float64(packetCount)
		}
		fmt.Fprintf(out, "Analysis complete in %s: %d packets (%.1f pkt/s), %d ClientHellos, %d ServerHellos, %d Certificates, %d threat events\n",
			elapsed.Round(time.Millisecond), packetCount, rate, chCount, shCount, certCount, threatCount)
	}

	return finish(exitCode)
}

// printable makes text from the network safe for a terminal: control and
// invalid characters are shown escaped, so a hostile SNI cannot move the
// cursor, change colours or add lines to the table.
func printable(s string) string {
	for _, r := range s {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			q := strconv.QuoteToGraphic(s)
			return q[1 : len(q)-1]
		}
	}
	return s
}

func matchesFilters(ev ja4.ForensicEvent, sniFilter, ja4Filter, ja4sFilter, catFilter string, alertOnly bool) bool {
	if sniFilter != "" && !strings.Contains(strings.ToLower(ev.SNI), strings.ToLower(sniFilter)) {
		return false
	}
	if ja4Filter != "" && !strings.HasPrefix(strings.ToLower(ev.JA4), strings.ToLower(ja4Filter)) {
		return false
	}
	if ja4sFilter != "" && !strings.HasPrefix(strings.ToLower(ev.JA4S), strings.ToLower(ja4sFilter)) {
		return false
	}
	if catFilter != "" && !strings.EqualFold(string(ev.Category), catFilter) {
		return false
	}
	if alertOnly && ev.ThreatScore == 0 {
		return false
	}
	return true
}

func filterReport(r *ja4.ForensicReport, sniFilter, ja4Filter, ja4sFilter, catFilter string, alertOnly bool, pqFilter string) {
	if sniFilter == "" && ja4Filter == "" && ja4sFilter == "" && catFilter == "" && !alertOnly && pqFilter == "" {
		return
	}
	matchSess := func(s *ja4.SessionRecord) bool {
		if !matchesPQ(s.PostQuantum, s.PostQuantumOffered, pqFilter) {
			return false
		}
		if sniFilter != "" && !strings.Contains(strings.ToLower(s.SNI), strings.ToLower(sniFilter)) {
			return false
		}
		if ja4Filter != "" && !strings.HasPrefix(strings.ToLower(s.JA4), strings.ToLower(ja4Filter)) {
			return false
		}
		if ja4sFilter != "" && !strings.HasPrefix(strings.ToLower(s.JA4S), strings.ToLower(ja4sFilter)) {
			return false
		}
		if catFilter != "" && !strings.EqualFold(string(s.Category), catFilter) {
			return false
		}
		if alertOnly && s.ThreatScore == 0 {
			return false
		}
		return true
	}

	var filteredSessions []*ja4.SessionRecord
	for _, s := range r.Sessions {
		if matchSess(s) {
			filteredSessions = append(filteredSessions, s)
		}
	}
	var filteredAlerts []*ja4.SessionRecord
	for _, a := range r.Alerts {
		if matchSess(a) {
			filteredAlerts = append(filteredAlerts, a)
		}
	}
	r.Sessions = filteredSessions
	r.Alerts = filteredAlerts
	r.TotalSessions = len(filteredSessions)
	r.ThreatSessions = len(filteredAlerts)
	r.PostQuantumSessions, r.ClassicalSessions, r.PostQuantumDeclined = ja4.CountKeyExchanges(filteredSessions)
}

// matchesPQ applies -filter-pq. pq is the negotiated answer (nil when unknown, as on a ClientHello event), offered
// whether the client offered a post-quantum group.
func matchesPQ(pq, offered *bool, filter string) bool {
	switch filter {
	case "":
		return true
	case "yes":
		return pq != nil && *pq
	case "no":
		return pq != nil && !*pq
	case "declined":
		return pq != nil && !*pq && offered != nil && *offered
	}
	return false
}

func formatEventTimeRFC3339(ts time.Time) string {
	if ts.IsZero() {
		return ""
	}
	return ts.UTC().Format(time.RFC3339Nano)
}

func printTabularEvent(w io.Writer, ev ja4.ForensicEvent) {
	typeTag := "CH"
	fp := ev.JA4
	label := ev.SNI
	switch ev.Type {
	case ja4.EventServerHello:
		typeTag = "SH"
		fp = ev.JA4S
		if label == "" {
			label = ev.SelectedCipher
		}
	case ja4.EventCertificate:
		typeTag = "CERT"
		fp = ev.JA4X
		if ev.CertSubjectCN != "" {
			label = ev.CertSubjectCN
		}
	}

	if label == "" {
		label = "<none>"
	}
	label = printable(label)
	if r := []rune(label); len(r) > 23 {
		label = string(r[:20]) + "..."
	}

	status := "CLEAN"
	if ev.AppName != "" && ev.ThreatScore == 0 {
		status = fmt.Sprintf("MATCH(%s: %s)", ev.Category, ev.AppName)
	}
	if ev.ThreatScore > 0 {
		status = fmt.Sprintf("ALERT(%d: %s)", ev.ThreatScore, strings.Join(ev.ThreatReasons, "; "))
	}

	tsStr := "00:00:00.000000"
	if !ev.Timestamp.IsZero() {
		tsStr = ev.Timestamp.UTC().Format("15:04:05.000000")
	}

	if ev.Type == ja4.EventServerHello && ev.PostQuantum != nil {
		kx := ev.KeyExchange
		if kx == "" {
			kx = "TLS1.2"
		}
		if *ev.PostQuantum {
			status += " [PQ " + kx + "]"
		} else if ev.PostQuantumOffered != nil && *ev.PostQuantumOffered {
			status += " [CLASSICAL " + kx + ", PQ offered]"
		} else {
			status += " [CLASSICAL " + kx + "]"
		}
	}

	fmt.Fprintf(w, "%-16s %-5s %-22s %-22s %-24s %-36s %s\n",
		tsStr, typeTag, ev.Src, ev.Dst, label, printable(fp), printable(status))
}
