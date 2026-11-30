package main

import (
	"bufio"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// FlowStore keeps a local copy of every exported flow as CSV, one file per
// hour (flows-2026-11-29_20.csv), and deletes files older than the retention.
type FlowStore struct {
	dir       string
	source    string
	retention time.Duration
	ifNames   map[uint32]string

	f         *os.File
	w         *bufio.Writer
	curName   string
	lastClean time.Time
}

const storeTimeFmt = "2006-01-02T15:04:05.000Z07:00"

func NewFlowStore(dir, source string, retention time.Duration, ifNames map[uint32]string) (*FlowStore, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("data directory: %w", err)
	}
	s := &FlowStore{dir: dir, source: source, retention: retention, ifNames: ifNames}
	s.clean(time.Now())
	return s, nil
}

func storeFileName(t time.Time) string { return "flows-" + t.Format("2006-01-02_15") + ".csv" }

// fileHour parses the hour from a flows-*.csv name (local time).
func fileHour(name string) (time.Time, bool) {
	if !strings.HasPrefix(name, "flows-") || !strings.HasSuffix(name, ".csv") {
		return time.Time{}, false
	}
	t, err := time.ParseInLocation("2006-01-02_15", strings.TrimSuffix(strings.TrimPrefix(name, "flows-"), ".csv"), time.Local)
	return t, err == nil
}

func (s *FlowStore) open(now time.Time) error {
	name := storeFileName(now)
	if name == s.curName && s.f != nil {
		return nil
	}
	s.closeFile()
	path := filepath.Join(s.dir, name)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	st, _ := f.Stat()
	s.f, s.w, s.curName = f, bufio.NewWriterSize(f, 64<<10), name
	if st == nil || st.Size() == 0 {
		s.w.WriteString("start,end,duration_ms,source,interface,ifindex,direction,ip_version,protocol,src_ip,src_port,dst_ip,dst_port,tos,tcp_flags,packets,bytes\r\n")
	}
	return nil
}

func (s *FlowStore) closeFile() {
	if s.f != nil {
		s.w.Flush()
		s.f.Close()
		s.f, s.w, s.curName = nil, nil, ""
	}
}

func protoName(p uint8) string {
	switch p {
	case 1:
		return "ICMP"
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	case 58:
		return "ICMPv6"
	case 47:
		return "GRE"
	case 50:
		return "ESP"
	}
	return strconv.Itoa(int(p))
}

func csvField(s string) string {
	if strings.ContainsAny(s, ",\"\r\n") {
		return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
	}
	return s
}

// Write appends flows to the current hourly file. Files are named by the
// wall-clock time they were written.
func (s *FlowStore) Write(flows []*Flow) error {
	now := time.Now()
	if err := s.open(now); err != nil {
		return err
	}
	src := csvField(s.source)
	var b []byte
	for _, f := range flows {
		dir, ver := "in", "4"
		if f.Direction == 1 {
			dir = "out"
		}
		if f.Key.Src.Is6() {
			ver = "6"
		}
		b = b[:0]
		b = f.First.AppendFormat(b, storeTimeFmt)
		b = append(b, ',')
		b = f.Last.AppendFormat(b, storeTimeFmt)
		b = append(b, ',')
		b = strconv.AppendInt(b, f.Last.Sub(f.First).Milliseconds(), 10)
		b = append(b, ',')
		b = append(b, src...)
		b = append(b, ',')
		b = append(b, csvField(s.ifNames[f.Key.IfIndex])...)
		b = append(b, ',')
		b = strconv.AppendUint(b, uint64(f.Key.IfIndex), 10)
		b = append(b, ',')
		b = append(b, dir...)
		b = append(b, ',')
		b = append(b, ver...)
		b = append(b, ',')
		b = append(b, protoName(f.Key.Proto)...)
		b = append(b, ',')
		b = append(b, f.Key.Src.String()...)
		b = append(b, ',')
		b = strconv.AppendUint(b, uint64(f.Key.SrcPort), 10)
		b = append(b, ',')
		b = append(b, f.Key.Dst.String()...)
		b = append(b, ',')
		b = strconv.AppendUint(b, uint64(f.Key.DstPort), 10)
		b = append(b, ',')
		b = strconv.AppendUint(b, uint64(f.Tos), 10)
		b = append(b, ',')
		b = append(b, tcpFlagString(f.TCPFlags)...)
		b = append(b, ',')
		b = strconv.AppendUint(b, f.Packets, 10)
		b = append(b, ',')
		b = strconv.AppendUint(b, f.Bytes, 10)
		b = append(b, '\r', '\n')
		if _, err := s.w.Write(b); err != nil {
			return err
		}
	}
	if err := s.w.Flush(); err != nil {
		return err
	}
	if now.Sub(s.lastClean) >= 10*time.Minute {
		s.clean(now)
	}
	return nil
}

// clean removes hourly files whose whole hour is older than the retention.
func (s *FlowStore) clean(now time.Time) {
	s.lastClean = now
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return
	}
	cutoff := now.Add(-s.retention)
	for _, e := range entries {
		h, ok := fileHour(e.Name())
		if !ok || e.Name() == s.curName {
			continue
		}
		if h.Add(time.Hour).Before(cutoff) {
			if err := os.Remove(filepath.Join(s.dir, e.Name())); err == nil {
				log.Printf("retention: removed %s", e.Name())
			}
		}
	}
}

func (s *FlowStore) Close() { s.closeFile() }

func tcpFlagString(f uint8) string {
	if f == 0 {
		return ""
	}
	const names = "FSRPAUEC"
	var b []byte
	for i := 0; i < 8; i++ {
		if f&(1<<i) != 0 {
			b = append(b, names[i])
		} else {
			b = append(b, '.')
		}
	}
	return string(b)
}

// dailyLog is an io.Writer that writes to winflowd-YYYY-MM-DD.log in dir and
// removes log files older than the retention.
type dailyLog struct {
	mu        sync.Mutex
	dir       string
	retention time.Duration
	day       string
	f         *os.File
}

func newDailyLog(dir string, retention time.Duration) (*dailyLog, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	d := &dailyLog{dir: dir, retention: retention}
	if err := d.rotate(time.Now()); err != nil {
		return nil, err
	}
	return d, nil
}

func (d *dailyLog) rotate(now time.Time) error {
	day := now.Format("2006-01-02")
	if day == d.day && d.f != nil {
		return nil
	}
	f, err := os.OpenFile(filepath.Join(d.dir, "winflowd-"+day+".log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	if d.f != nil {
		d.f.Close()
	}
	d.f, d.day = f, day
	if d.retention > 0 {
		cutoff := now.Add(-d.retention)
		entries, _ := os.ReadDir(d.dir)
		for _, e := range entries {
			n := e.Name()
			if !strings.HasPrefix(n, "winflowd-") || !strings.HasSuffix(n, ".log") || n == "winflowd-"+day+".log" {
				continue
			}
			t, err := time.ParseInLocation("2006-01-02", strings.TrimSuffix(strings.TrimPrefix(n, "winflowd-"), ".log"), time.Local)
			if err == nil && t.AddDate(0, 0, 1).Before(cutoff) {
				os.Remove(filepath.Join(d.dir, n))
			}
		}
	}
	return nil
}

func (d *dailyLog) Write(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.rotate(time.Now()); err != nil && d.f == nil {
		return 0, err
	}
	return d.f.Write(p)
}
