// SPDX-License-Identifier: GPL-3.0-only
package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	DefaultTCPFile          = "/proc/net/tcp"
	DefaultTCP6File         = "/proc/net/tcp6"
	DefaultWatchInterval    = 0
	DefaultResolveTimeout   = 500 * time.Millisecond
	DefaultMaxProcessAge    = 2 * time.Second
	DefaultMaxConcurrentDNS = 10
	MinFieldCount           = 10
	MaxConcurrentDNSLimit   = 1000
	MaxResolveTimeout       = 30 * time.Second
	MinWatchInterval        = 100 * time.Millisecond
	DefaultBatchSize        = 1000
	MaxCacheSize            = 10000
)

var (
	warnLog  = log.New(os.Stderr, "WARNING: ", log.LstdFlags)
	errorLog = log.New(os.Stderr, "ERROR: ", log.LstdFlags)
	debugLog = log.New(os.Stderr, "DEBUG: ", log.LstdFlags)
	infoLog  = log.New(os.Stderr, "INFO: ", log.LstdFlags)
)

var tcpStates = map[int]string{
	1:  "ESTABLISHED",
	2:  "SYN_SENT",
	3:  "SYN_RECV",
	4:  "FIN_WAIT1",
	5:  "FIN_WAIT2",
	6:  "TIME_WAIT",
	7:  "CLOSE",
	8:  "CLOSE_WAIT",
	9:  "LAST_ACK",
	10: "LISTEN",
	11: "CLOSING",
	12: "NEW_SYN_RECV",
}

var stateColors = map[string]string{
	"ESTABLISHED":  "\033[32m%s\033[0m",
	"LISTEN":       "\033[34m%s\033[0m",
	"CLOSE":        "\033[31m%s\033[0m",
	"TIME_WAIT":    "\033[33m%s\033[0m",
	"SYN_SENT":     "\033[36m%s\033[0m",
	"SYN_RECV":     "\033[36m%s\033[0m",
	"FIN_WAIT1":    "\033[35m%s\033[0m",
	"FIN_WAIT2":    "\033[35m%s\033[0m",
	"CLOSE_WAIT":   "\033[31m%s\033[0m",
	"LAST_ACK":     "\033[31m%s\033[0m",
	"CLOSING":      "\033[31m%s\033[0m",
	"NEW_SYN_RECV": "\033[36m%s\033[0m",
	"UNKNOWN":      "\033[90m%s\033[0m",
}

type ConnectionError struct {
	Op   string
	Path string
	Err  error
}

func (e *ConnectionError) Error() string {
	if e.Path != "" {
		return fmt.Sprintf("%s %s: %v", e.Op, e.Path, e.Err)
	}
	return fmt.Sprintf("%s: %v", e.Op, e.Err)
}

func (e *ConnectionError) Unwrap() error {
	return e.Err
}

type ParseError struct {
	Field string
	Value string
	Err   error
}

func (e *ParseError) Error() string {
	return fmt.Sprintf("parse error for %s '%s': %v", e.Field, e.Value, e.Err)
}

func (e *ParseError) Unwrap() error {
	return e.Err
}

type ConfigError struct {
	Field string
	Value interface{}
	Err   error
}

func (e *ConfigError) Error() string {
	return fmt.Sprintf("config error for %s '%v': %v", e.Field, e.Value, e.Err)
}

func (e *ConfigError) Unwrap() error {
	return e.Err
}

type DNSError struct {
	IP  string
	Err error
}

func (e *DNSError) Error() string {
	return fmt.Sprintf("DNS resolution failed for %s: %v", e.IP, e.Err)
}

func (e *DNSError) Unwrap() error {
	return e.Err
}

type FilterError struct {
	FilterType string
	Value      string
	Err        error
}

func (e *FilterError) Error() string {
	return fmt.Sprintf("filter error for %s '%s': %v", e.FilterType, e.Value, e.Err)
}

func (e *FilterError) Unwrap() error {
	return e.Err
}

type Socket struct {
	Family     string `json:"family"`
	Inode      string `json:"inode"`
	UID        uint64 `json:"uid"`
	TxQueue    uint64 `json:"tx_queue"`
	RxQueue    uint64 `json:"rx_queue"`
	LocalIP    string `json:"local_ip"`
	LocalPort  int    `json:"local_port"`
	RemoteIP   string `json:"remote_ip"`
	RemotePort int    `json:"remote_port"`
	State      string `json:"state"`
	Process    string `json:"process"`
	Resolved   string `json:"resolved,omitempty"`
}

type ConnectionStats struct {
	Total     int            `json:"total"`
	ByState   map[string]int `json:"by_state"`
	ByProcess map[string]int `json:"by_process"`
	Timestamp time.Time      `json:"timestamp"`
	IPv4Count int            `json:"ipv4_count"`
	IPv6Count int            `json:"ipv6_count"`
}

type Config struct {
	TCPFile          string        `json:"tcp_file"`
	TCP6File         string        `json:"tcp6_file"`
	WatchInterval    time.Duration `json:"watch_interval"`
	State            string        `json:"state"`
	LocalIP          string        `json:"local_ip"`
	RemoteIP         string        `json:"remote_ip"`
	Port             int           `json:"port"`
	Process          string        `json:"process"`
	SortBy           string        `json:"sort"`
	Format           string        `json:"format"`
	NoColor          bool          `json:"no_color"`
	Verbose          bool          `json:"verbose"`
	ShowStats        bool          `json:"show_stats"`
	Resolve          bool          `json:"resolve"`
	ResolveTimeout   time.Duration `json:"resolve_timeout"`
	Summary          bool          `json:"summary"`
	MaxProcessAge    time.Duration `json:"max_process_age"`
	MaxConcurrentDNS int           `json:"max_concurrent_dns"`
	BatchSize        int           `json:"batch_size"`
	ExportFile       string        `json:"export_file"`
	ExportFormat     string        `json:"export_format"`
	ConfigFile       string        `json:"-"`
}

type Logger struct {
	verbose bool
}

func NewLogger(verbose bool) *Logger {
	return &Logger{verbose: verbose}
}

func (l *Logger) Debug(format string, args ...interface{}) {
	if l.verbose {
		debugLog.Printf(format, args...)
	}
}

func (l *Logger) Info(format string, args ...interface{}) {
	infoLog.Printf(format, args...)
}

func (l *Logger) Warn(format string, args ...interface{}) {
	warnLog.Printf(format, args...)
}

func (l *Logger) Error(format string, args ...interface{}) {
	errorLog.Printf(format, args...)
}

type FileReader interface {
	ReadFile(path string) ([]byte, error)
	ReadDir(path string) ([]os.DirEntry, error)
	Readlink(path string) (string, error)
	Open(path string) (*os.File, error)
	Stat(path string) (os.FileInfo, error)
}

type OSFileReader struct{}

func (o *OSFileReader) ReadFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}

func (o *OSFileReader) ReadDir(path string) ([]os.DirEntry, error) {
	return os.ReadDir(path)
}

func (o *OSFileReader) Readlink(path string) (string, error) {
	return os.Readlink(path)
}

func (o *OSFileReader) Open(path string) (*os.File, error) {
	return os.Open(path)
}

func (o *OSFileReader) Stat(path string) (os.FileInfo, error) {
	return os.Stat(path)
}

type DNSCache struct {
	mu      sync.RWMutex
	entries map[string]dnsCacheEntry
	ttl     time.Duration
	maxSize int
}

type dnsCacheEntry struct {
	hostname  string
	expiresAt time.Time
}

func NewDNSCache(ttl time.Duration, maxSize int) *DNSCache {
	cache := &DNSCache{
		entries: make(map[string]dnsCacheEntry),
		ttl:     ttl,
		maxSize: maxSize,
	}
	go cache.cleanup()
	return cache
}

func (c *DNSCache) Get(ip string) (string, bool) {
	c.mu.RLock()
	entry, exists := c.entries[ip]
	c.mu.RUnlock()

	if !exists {
		return "", false
	}

	if time.Now().After(entry.expiresAt) {
		c.mu.Lock()
		delete(c.entries, ip)
		c.mu.Unlock()
		return "", false
	}

	return entry.hostname, true
}

func (c *DNSCache) Set(ip, hostname string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if len(c.entries) >= c.maxSize {
		c.evictOldest()
	}

	c.entries[ip] = dnsCacheEntry{
		hostname:  hostname,
		expiresAt: time.Now().Add(c.ttl),
	}
}

func (c *DNSCache) evictOldest() {
	var oldestKey string
	var oldestTime time.Time

	for k, v := range c.entries {
		if oldestKey == "" || v.expiresAt.Before(oldestTime) {
			oldestKey = k
			oldestTime = v.expiresAt
		}
	}

	if oldestKey != "" {
		delete(c.entries, oldestKey)
	}
}

func (c *DNSCache) cleanup() {
	ticker := time.NewTicker(c.ttl)
	defer ticker.Stop()

	for range ticker.C {
		c.mu.Lock()
		now := time.Now()
		for k, v := range c.entries {
			if now.After(v.expiresAt) {
				delete(c.entries, k)
			}
		}
		c.mu.Unlock()
	}
}

type ProcessManager struct {
	mu         sync.RWMutex
	cache      map[string]string
	lastUpdate time.Time
	fileReader FileReader
	logger     *Logger
	hitCount   int64
	missCount  int64
}

func NewProcessManager(fileReader FileReader, logger *Logger) *ProcessManager {
	return &ProcessManager{
		cache:      make(map[string]string),
		fileReader: fileReader,
		logger:     logger,
	}
}

func (pm *ProcessManager) Get(refreshInterval time.Duration) map[string]string {
	pm.mu.Lock()
	cacheValid := pm.cache != nil && time.Since(pm.lastUpdate) <= refreshInterval
	if cacheValid {
		result := make(map[string]string, len(pm.cache))
		for k, v := range pm.cache {
			result[k] = v
		}
		pm.hitCount++
		pm.mu.Unlock()
		return result
	}
	pm.mu.Unlock()

	pm.mu.Lock()
	defer pm.mu.Unlock()

	if pm.cache != nil && time.Since(pm.lastUpdate) <= refreshInterval {
		result := make(map[string]string, len(pm.cache))
		for k, v := range pm.cache {
			result[k] = v
		}
		pm.hitCount++
		return result
	}

	pm.cache = pm.buildProcessMap()
	pm.lastUpdate = time.Now()

	if len(pm.cache) > MaxCacheSize {
		newCache := make(map[string]string)
		count := 0
		for k, v := range pm.cache {
			newCache[k] = v
			count++
			if count >= MaxCacheSize {
				break
			}
		}
		pm.cache = newCache
	}

	pm.missCount++

	result := make(map[string]string, len(pm.cache))
	for k, v := range pm.cache {
		result[k] = v
	}
	return result
}

func (pm *ProcessManager) GetStats() (hits, misses int64) {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	return pm.hitCount, pm.missCount
}

func (pm *ProcessManager) buildProcessMap() map[string]string {
	processMap := make(map[string]string)
	procs, err := pm.fileReader.ReadDir("/proc")
	if err != nil {
		pm.logger.Warn("Failed to read /proc: %v", err)
		return processMap
	}

	for _, proc := range procs {
		if !proc.IsDir() {
			continue
		}

		pid := proc.Name()
		if !isPid(pid) {
			continue
		}

		inodes := pm.getSocketInodes(pid)
		processName := pm.getProcessName(pid)

		if processName != "" {
			for inode := range inodes {
				owner := fmt.Sprintf("%s (%s)", processName, pid)
				if processMap[inode] != "" {
					processMap[inode] += ", "
				}
				processMap[inode] += owner
			}
		}
	}
	return processMap
}

func (pm *ProcessManager) getSocketInodes(pid string) map[string]bool {
	inodes := make(map[string]bool)
	fdPath := fmt.Sprintf("/proc/%s/fd", pid)

	fds, err := pm.fileReader.ReadDir(fdPath)
	if err != nil {
		return inodes
	}

	for _, fd := range fds {
		fdFullPath := filepath.Join(fdPath, fd.Name())
		target, err := pm.fileReader.Readlink(fdFullPath)
		if err != nil || !strings.HasPrefix(target, "socket:[") {
			continue
		}
		inode := strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")
		inodes[inode] = true
	}
	return inodes
}

func (pm *ProcessManager) getProcessName(pid string) string {
	commPath := fmt.Sprintf("/proc/%s/comm", pid)
	if commData, err := pm.fileReader.ReadFile(commPath); err == nil {
		return strings.TrimSpace(string(commData))
	}

	cmdlinePath := fmt.Sprintf("/proc/%s/cmdline", pid)
	if cmdlineData, err := pm.fileReader.ReadFile(cmdlinePath); err == nil {
		cmdline := strings.TrimSpace(string(cmdlineData))
		if strings.Contains(cmdline, "\x00") {
			cmdline = strings.Split(cmdline, "\x00")[0]
		}
		return filepath.Base(cmdline)
	}

	return ""
}

type ConnectionTracker struct {
	mu          sync.RWMutex
	history     map[string]time.Time
	maxHistory  time.Duration
	cleanupStop chan struct{}
}

func NewConnectionTracker(maxHistory time.Duration) *ConnectionTracker {
	tracker := &ConnectionTracker{
		history:     make(map[string]time.Time),
		maxHistory:  maxHistory,
		cleanupStop: make(chan struct{}),
	}
	go tracker.startCleanup()
	return tracker
}

func (ct *ConnectionTracker) startCleanup() {
	ticker := time.NewTicker(ct.maxHistory / 2)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			ct.cleanup()
		case <-ct.cleanupStop:
			return
		}
	}
}

func (ct *ConnectionTracker) Track(connKey string) {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	if _, exists := ct.history[connKey]; !exists {
		ct.history[connKey] = time.Now()
	}
}

func (ct *ConnectionTracker) cleanup() {
	ct.mu.Lock()
	defer ct.mu.Unlock()
	now := time.Now()
	for key, firstSeen := range ct.history {
		if now.Sub(firstSeen) > ct.maxHistory {
			delete(ct.history, key)
		}
	}
}

func (ct *ConnectionTracker) GetDuration(connKey string) time.Duration {
	ct.mu.RLock()
	defer ct.mu.RUnlock()
	if firstSeen, exists := ct.history[connKey]; exists {
		return time.Since(firstSeen)
	}
	return 0
}

func (ct *ConnectionTracker) Close() {
	if ct.cleanupStop != nil {
		close(ct.cleanupStop)
	}
}

type Exporter interface {
	Export(sockets []Socket, stats ConnectionStats) error
}

type JSONExporter struct {
	filePath string
}

func (e *JSONExporter) Export(sockets []Socket, stats ConnectionStats) error {
	file, err := os.OpenFile(e.filePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer file.Close()

	data := map[string]interface{}{
		"connections": sockets,
		"statistics":  stats,
		"timestamp":   time.Now(),
	}

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	return encoder.Encode(data)
}

type CSVExporter struct {
	filePath string
}

func (e *CSVExporter) Export(sockets []Socket, stats ConnectionStats) error {
	file, err := os.OpenFile(e.filePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer file.Close()

	writer := csv.NewWriter(file)
	defer writer.Flush()

	headers := []string{"LocalIP", "LocalPort", "RemoteIP", "RemotePort", "State", "Process", "Resolved"}
	if err := writer.Write(headers); err != nil {
		return err
	}

	for _, socket := range sockets {
		record := []string{
			socket.LocalIP,
			strconv.Itoa(socket.LocalPort),
			socket.RemoteIP,
			strconv.Itoa(socket.RemotePort),
			socket.State,
			socket.Process,
			socket.Resolved,
		}
		if err := writer.Write(record); err != nil {
			return err
		}
	}

	return nil
}

type StreamingJSONExporter struct {
	filePath string
}

func (e *StreamingJSONExporter) Export(sockets []Socket, stats ConnectionStats) error {
	file, err := os.OpenFile(e.filePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer file.Close()

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")

	if err := encoder.Encode(map[string]interface{}{
		"statistics":  stats,
		"timestamp":   time.Now(),
		"connections": sockets,
	}); err != nil {
		return err
	}

	return nil
}

type PerformanceTracker struct {
	mu           sync.RWMutex
	measurements map[string]time.Duration
}

func NewPerformanceTracker() *PerformanceTracker {
	return &PerformanceTracker{
		measurements: make(map[string]time.Duration),
	}
}

func (pt *PerformanceTracker) Measure(operation string, fn func()) {
	start := time.Now()
	fn()
	duration := time.Since(start)

	pt.mu.Lock()
	pt.measurements[operation] = duration
	pt.mu.Unlock()
}

func (pt *PerformanceTracker) GetMeasurements() map[string]time.Duration {
	pt.mu.RLock()
	defer pt.mu.RUnlock()
	result := make(map[string]time.Duration)
	for k, v := range pt.measurements {
		result[k] = v
	}
	return result
}

var socketPool = sync.Pool{
	New: func() interface{} {
		return make([]Socket, 0, 50)
	},
}

func isPid(name string) bool {
	if name == "" {
		return false
	}
	for _, char := range name {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

func safePath(path string) bool {
	if path == "" {
		return false
	}

	cleanPath := filepath.Clean(path)

	if !strings.HasPrefix(cleanPath, "/proc/net/") {
		return false
	}

	if strings.Contains(cleanPath, "..") {
		return false
	}

	return true
}

func validateIPRange(ipRange string) error {
	if ipRange == "" {
		return nil
	}
	if _, _, err := net.ParseCIDR(ipRange); err == nil {
		return nil
	}
	if net.ParseIP(ipRange) != nil {
		return nil
	}
	return fmt.Errorf("invalid IP range: %s", ipRange)
}

// parseHexIPPort decodes native-endian 32-bit words emitted by Linux procfs.
func parseHexIPPort(s string, isIPv6 bool) (string, int, error) {
	address, portText, ok := strings.Cut(s, ":")
	if !ok {
		return "", 0, fmt.Errorf("invalid endpoint %q", s)
	}
	raw, err := hex.DecodeString(address)
	size := 4
	if isIPv6 {
		size = 16
	}
	if err != nil || len(raw) != size {
		return "", 0, fmt.Errorf("invalid address %q", address)
	}
	for i := 0; i < size; i += 4 {
		word := binary.BigEndian.Uint32(raw[i : i+4])
		binary.NativeEndian.PutUint32(raw[i:i+4], word)
	}
	port, err := strconv.ParseUint(portText, 16, 16)
	if err != nil {
		return "", 0, err
	}
	return net.IP(raw).String(), int(port), nil
}

func readTCPConnectionsWithReader(reader FileReader, filePath string, verbose bool, isIPv6 bool, procMap map[string]string, logger *Logger) ([]Socket, error) {
	if !safePath(filePath) {
		return nil, &ConnectionError{Op: "open", Path: filePath, Err: errors.New("invalid path")}
	}

	file, err := reader.Open(filePath)
	if err != nil {

		return nil, &ConnectionError{Op: "open", Path: filePath, Err: err}
	}
	defer file.Close()

	sockets := socketPool.Get().([]Socket)
	sockets = sockets[:0]

	defer func() {
		for i := range sockets {
			sockets[i] = Socket{}
		}
		sockets = sockets[:0]
		socketPool.Put(sockets)
	}()

	scanner := bufio.NewScanner(file)
	if !scanner.Scan() {
		return sockets, nil
	}

	lineNum := 1
	for scanner.Scan() {
		lineNum++
		line := scanner.Text()
		fields := strings.Fields(line)
		if len(fields) < MinFieldCount {
			if verbose {
				logger.Warn("Skipping malformed line %d in %s: %s", lineNum, filePath, line)
			}
			continue
		}

		localIP, localPort, err := parseHexIPPort(fields[1], isIPv6)
		if err != nil {
			if verbose {
				logger.Warn("Line %d: local parse error: %v", lineNum, err)
			}
			continue
		}

		remoteIP, remotePort, err := parseHexIPPort(fields[2], isIPv6)
		if err != nil {
			if verbose {
				logger.Warn("Line %d: remote parse error: %v", lineNum, err)
			}
			continue
		}

		stateCode, err := strconv.ParseInt(fields[3], 16, 32)
		if err != nil {
			if verbose {
				logger.Warn("Line %d: state parse error: %v", lineNum, err)
			}
			continue
		}

		state := tcpStates[int(stateCode)]
		if state == "" {
			state = fmt.Sprintf("UNKNOWN(%d)", stateCode)
		}

		inode := fields[9]
		process := procMap[inode]
		if process == "" {
			process = "Unknown"
		}

		tx, rx, _ := strings.Cut(fields[4], ":")
		txq, e1 := strconv.ParseUint(tx, 16, 64)
		rxq, e2 := strconv.ParseUint(rx, 16, 64)
		uid, e3 := strconv.ParseUint(fields[7], 10, 64)
		if e1 != nil || e2 != nil || e3 != nil {
			continue
		}
		family := "ipv4"
		if isIPv6 {
			family = "ipv6"
		}
		sockets = append(sockets, Socket{Family: family, Inode: inode, UID: uid, TxQueue: txq, RxQueue: rxq,
			LocalIP:    localIP,
			LocalPort:  localPort,
			RemoteIP:   remoteIP,
			RemotePort: remotePort,
			State:      state,
			Process:    process,
		})
	}

	if err := scanner.Err(); err != nil {
		return nil, &ConnectionError{Op: "read", Path: filePath, Err: err}
	}

	result := make([]Socket, len(sockets))
	copy(result, sockets)
	return result, nil
}

func readAllConnections(tcpFile, tcp6File string, verbose bool, maxProcessAge time.Duration, procManager *ProcessManager, fileReader FileReader, logger *Logger) ([]Socket, []string) {
	var sockets []Socket
	var errors []string
	var mu sync.Mutex
	var wg sync.WaitGroup

	procMap := procManager.Get(maxProcessAge)

	for _, filePath := range []string{tcpFile, tcp6File} {
		wg.Add(1)
		go func(path string, isIPv6 bool) {
			defer wg.Done()
			connections, err := readTCPConnectionsWithReader(fileReader, path, verbose, isIPv6, procMap, logger)
			if err != nil {
				mu.Lock()
				errors = append(errors, err.Error())
				mu.Unlock()
				return
			}
			mu.Lock()
			sockets = append(sockets, connections...)
			mu.Unlock()
		}(filePath, filePath == tcp6File)
	}
	wg.Wait()
	return sockets, errors
}

func validateFilters(state, localIP, remoteIP string) error {
	if state != "" {
		valid := false
		for _, validState := range tcpStates {
			if strings.EqualFold(state, validState) {
				valid = true
				break
			}
		}
		if !valid {
			return &FilterError{FilterType: "state", Value: state, Err: errors.New("invalid state filter")}
		}
	}

	if err := validateIPRange(localIP); err != nil {
		return &FilterError{FilterType: "local_ip", Value: localIP, Err: err}
	}

	if err := validateIPRange(remoteIP); err != nil {
		return &FilterError{FilterType: "remote_ip", Value: remoteIP, Err: err}
	}

	return nil
}

func (c *Config) Validate() error {
	if c.Port < 0 || c.Port > 65535 {
		return fmt.Errorf("invalid port")
	}
	if c.ExportFile != "" && c.ExportFormat != "json" && c.ExportFormat != "csv" {
		return fmt.Errorf("invalid export format")
	}
	if c.WatchInterval < 0 {
		return &ConfigError{Field: "watch_interval", Value: c.WatchInterval, Err: errors.New("cannot be negative")}
	}

	if c.MaxProcessAge <= 0 {
		return &ConfigError{Field: "max_process_age", Value: c.MaxProcessAge, Err: errors.New("must be positive")}
	}

	if c.ResolveTimeout < 0 {
		return &ConfigError{Field: "resolve_timeout", Value: c.ResolveTimeout, Err: errors.New("cannot be negative")}
	}

	if c.ResolveTimeout > MaxResolveTimeout {
		return &ConfigError{Field: "resolve_timeout", Value: c.ResolveTimeout, Err: fmt.Errorf("too long, max %v", MaxResolveTimeout)}
	}

	if c.MaxConcurrentDNS <= 0 {
		return &ConfigError{Field: "max_concurrent_dns", Value: c.MaxConcurrentDNS, Err: errors.New("must be positive")}
	}

	if c.MaxConcurrentDNS > MaxConcurrentDNSLimit {
		return &ConfigError{Field: "max_concurrent_dns", Value: c.MaxConcurrentDNS, Err: fmt.Errorf("too high, max %d", MaxConcurrentDNSLimit)}
	}

	validSort := map[string]bool{"state": true, "local_ip": true, "remote_ip": true, "port": true, "process": true}
	if !validSort[c.SortBy] {
		return &ConfigError{
			Field: "sort",
			Value: c.SortBy,
			Err:   errors.New("must be one of: state, local_ip, remote_ip, port, process"),
		}
	}

	validFormats := map[string]bool{"table": true, "json": true, "csv": true}
	if !validFormats[c.Format] {
		return &ConfigError{
			Field: "format",
			Value: c.Format,
			Err:   errors.New("must be one of: table, json, csv"),
		}
	}

	if c.BatchSize <= 0 {
		c.BatchSize = DefaultBatchSize
	}

	return validateFilters(c.State, c.LocalIP, c.RemoteIP)
}

func (c *Config) ApplyDefaults() {
	if c.TCPFile == "" {
		c.TCPFile = DefaultTCPFile
	}
	if c.TCP6File == "" {
		c.TCP6File = DefaultTCP6File
	}
	if c.WatchInterval == 0 {
		c.WatchInterval = DefaultWatchInterval
	}
	if c.ResolveTimeout == 0 {
		c.ResolveTimeout = DefaultResolveTimeout
	}
	if c.MaxProcessAge == 0 {
		c.MaxProcessAge = DefaultMaxProcessAge
	}
	if c.MaxConcurrentDNS == 0 {
		c.MaxConcurrentDNS = DefaultMaxConcurrentDNS
	}
	if c.SortBy == "" {
		c.SortBy = "state"
	}
	if c.Format == "" {
		c.Format = "table"
	}
	if c.BatchSize == 0 {
		c.BatchSize = DefaultBatchSize
	}
}

func hostPrefix(ip string) string {
	if strings.Contains(ip, ":") {
		return "/128"
	}
	return "/32"
}

func filterSockets(sockets []Socket, state, localIP, remoteIP, process string, port int) ([]Socket, error) {
	if state == "" && localIP == "" && remoteIP == "" && port == 0 && process == "" {
		return sockets, nil
	}

	var localNet, remoteNet *net.IPNet
	var err error

	if localIP != "" {
		if _, localNet, err = net.ParseCIDR(localIP); err != nil {
			_, localNet, err = net.ParseCIDR(localIP + hostPrefix(localIP))
			if err != nil {
				return nil, &FilterError{FilterType: "local_ip", Value: localIP, Err: err}
			}
		}
	}

	if remoteIP != "" {
		if _, remoteNet, err = net.ParseCIDR(remoteIP); err != nil {
			_, remoteNet, err = net.ParseCIDR(remoteIP + hostPrefix(remoteIP))
			if err != nil {
				return nil, &FilterError{FilterType: "remote_ip", Value: remoteIP, Err: err}
			}
		}
	}

	var filtered []Socket
	for _, s := range sockets {
		if state != "" && s.State != strings.ToUpper(state) {
			continue
		}
		if localNet != nil && !localNet.Contains(net.ParseIP(s.LocalIP)) {
			continue
		}
		if remoteNet != nil && !remoteNet.Contains(net.ParseIP(s.RemoteIP)) {
			continue
		}
		if port != 0 && s.LocalPort != port && s.RemotePort != port {
			continue
		}
		if process != "" && !strings.Contains(strings.ToLower(s.Process), strings.ToLower(process)) {
			continue
		}
		filtered = append(filtered, s)
	}
	return filtered, nil
}

func sortSockets(sockets []Socket, sortBy string) []Socket {
	sort.Slice(sockets, func(i, j int) bool {
		switch sortBy {
		case "state":
			return sockets[i].State < sockets[j].State
		case "local_ip":
			return sockets[i].LocalIP < sockets[j].LocalIP
		case "remote_ip":
			return sockets[i].RemoteIP < sockets[j].RemoteIP
		case "port":
			if sockets[i].LocalPort == sockets[j].LocalPort {
				return sockets[i].RemotePort < sockets[j].RemotePort
			}
			return sockets[i].LocalPort < sockets[j].LocalPort
		case "process":
			return sockets[i].Process < sockets[j].Process
		default:
			return false
		}
	})
	return sockets
}

func calculateStats(sockets []Socket) ConnectionStats {
	stats := ConnectionStats{
		ByState:   make(map[string]int),
		ByProcess: make(map[string]int),
		Timestamp: time.Now(),
		Total:     len(sockets),
	}

	for _, socket := range sockets {
		stats.ByState[socket.State]++
		stats.ByProcess[socket.Process]++

		if socket.Family == "ipv6" {
			stats.IPv6Count++
		} else {
			stats.IPv4Count++
		}
	}

	return stats
}

type DNSWorkerPool struct {
	jobs   chan func()
	wg     sync.WaitGroup
	logger *Logger
	ctx    context.Context
	cancel context.CancelFunc
}

func NewDNSWorkerPool(maxWorkers int, logger *Logger) *DNSWorkerPool {
	ctx, cancel := context.WithCancel(context.Background())

	pool := &DNSWorkerPool{
		jobs:   make(chan func(), maxWorkers*2),
		logger: logger,
		ctx:    ctx,
		cancel: cancel,
	}

	for i := 0; i < maxWorkers; i++ {
		pool.wg.Add(1)
		go pool.worker()
	}

	return pool
}

func (p *DNSWorkerPool) worker() {
	defer p.wg.Done()
	for {
		select {
		case job, ok := <-p.jobs:
			if !ok {
				return
			}
			job()
		case <-p.ctx.Done():
			return
		}
	}
}

func (p *DNSWorkerPool) Submit(job func()) error {
	select {
	case p.jobs <- job:
		return nil
	case <-p.ctx.Done():
		return p.ctx.Err()
	}
}

func (p *DNSWorkerPool) Wait() {
	p.cancel()
	close(p.jobs)
	p.wg.Wait()
}

func resolveHosts(ctx context.Context, sockets []Socket, timeout time.Duration, maxConcurrent int, dnsCache *DNSCache, logger *Logger) error {
	if maxConcurrent <= 0 {
		maxConcurrent = DefaultMaxConcurrentDNS
	}
	if len(sockets) == 0 {
		return nil
	}

	pool := NewDNSWorkerPool(maxConcurrent, logger)
	defer pool.Wait()

	resolver := &net.Resolver{}

	var mu sync.Mutex
	var resolveErrors []error
	var wg sync.WaitGroup

	for i := range sockets {
		wg.Add(1)

		if err := pool.Submit(func() {
			defer wg.Done()

			ip := sockets[i].RemoteIP
			if ip == "0.0.0.0" || ip == "::" || ip == "*" {
				return
			}

			if cached, found := dnsCache.Get(ip); found {
				sockets[i].Resolved = cached
				return
			}

			resolveCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()

			names, err := resolver.LookupAddr(resolveCtx, ip)
			if err == nil && len(names) > 0 {
				hostname := strings.TrimRight(names[0], ".")
				sockets[i].Resolved = hostname
				dnsCache.Set(ip, hostname)
			} else {
				mu.Lock()
				resolveErrors = append(resolveErrors, &DNSError{IP: ip, Err: err})
				mu.Unlock()
			}
		}); err != nil {
			wg.Done()
			logger.Warn("Failed to submit DNS job: %v", err)
		}
	}

	wg.Wait()

	if len(resolveErrors) > 0 {
		return fmt.Errorf("DNS resolution had %d errors", len(resolveErrors))
	}

	return nil
}

type columnWidths struct {
	state  int
	local  int
	remote int
	proc   int
}

func calculateColumnWidths(sockets []Socket) columnWidths {
	widths := columnWidths{
		state:  len("State"),
		local:  len("Local Address"),
		remote: len("Remote Address"),
		proc:   len("Process"),
	}

	for _, s := range sockets {
		if len(s.State) > widths.state {
			widths.state = len(s.State)
		}

		l := net.JoinHostPort(s.LocalIP, strconv.Itoa(s.LocalPort))
		if len(l) > widths.local {
			widths.local = len(l)
		}

		r := net.JoinHostPort(s.RemoteIP, strconv.Itoa(s.RemotePort))
		if len(r) > widths.remote {
			widths.remote = len(r)
		}

		proc := s.Process
		if s.Resolved != "" {
			proc = fmt.Sprintf("%s [%s]", proc, s.Resolved)
		}
		if len(proc) > widths.proc {
			widths.proc = len(proc)
		}
	}

	return widths
}

func displayTableHeader(widths columnWidths) {
	fmt.Printf("\nACTIVE TCP CONNECTIONS:\n")
	fmt.Printf("%-*s %-*s %-*s %-*s\n",
		widths.state, "State",
		widths.local, "Local Address",
		widths.remote, "Remote Address",
		widths.proc, "Process")
	fmt.Println(strings.Repeat("-", widths.state+widths.local+widths.remote+widths.proc+3))
}

func formatTableRow(s Socket, widths columnWidths, noColor bool) {
	state := s.State
	if !noColor {
		if cf, ok := stateColors[s.State]; ok {
			state = fmt.Sprintf(cf, s.State)
		}
	}

	localAddr := net.JoinHostPort(s.LocalIP, strconv.Itoa(s.LocalPort))
	remoteAddr := net.JoinHostPort(s.RemoteIP, strconv.Itoa(s.RemotePort))
	process := s.Process

	if s.Resolved != "" {
		process = fmt.Sprintf("%s [%s]", process, s.Resolved)
	}

	fmt.Printf("%-*s %-*s %-*s %-*s\n",
		widths.state, state,
		widths.local, localAddr,
		widths.remote, remoteAddr,
		widths.proc, process)
}

func displayJSON(sockets []Socket, showStats bool) error {
	if sockets == nil {
		sockets = []Socket{}
	}
	var output interface{}
	if showStats {
		stats := calculateStats(sockets)
		output = map[string]interface{}{
			"connections": sockets,
			"statistics":  stats,
		}
	} else {
		output = sockets
	}
	data, err := json.MarshalIndent(output, "", "  ")
	if err != nil {
		return fmt.Errorf("error marshaling JSON: %w", err)
	}
	fmt.Println(string(data))
	return nil
}

func displayCSV(sockets []Socket) error {
	writer := csv.NewWriter(os.Stdout)
	defer writer.Flush()

	headers := []string{"State", "LocalIP", "LocalPort", "RemoteIP", "RemotePort", "Process"}
	if err := writer.Write(headers); err != nil {
		return fmt.Errorf("error writing CSV header: %w", err)
	}

	for _, s := range sockets {
		record := []string{
			s.State,
			s.LocalIP,
			strconv.Itoa(s.LocalPort),
			s.RemoteIP,
			strconv.Itoa(s.RemotePort),
			s.Process,
		}
		if err := writer.Write(record); err != nil {
			return fmt.Errorf("error writing CSV record: %w", err)
		}
	}
	return nil
}

func displayConnections(sockets []Socket, format string, noColor bool, watchMode bool, showStats bool) {
	if len(sockets) == 0 && format == "table" {
		fmt.Println("No active TCP connections found")
		return
	}

	if watchMode && format == "table" && showStats {
		stats := calculateStats(sockets)
		fmt.Printf("%s - %d connections [EST:%d LISTEN:%d TIME_WAIT:%d]\n",
			time.Now().Format("2006-01-02 15:04:05"),
			stats.Total,
			stats.ByState["ESTABLISHED"],
			stats.ByState["LISTEN"],
			stats.ByState["TIME_WAIT"])
	}

	switch format {
	case "json":
		if err := displayJSON(sockets, showStats); err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
		}
	case "csv":
		if err := displayCSV(sockets); err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
		}
	default:
		widths := calculateColumnWidths(sockets)
		if !watchMode {
			displayTableHeader(widths)
		}
		for _, s := range sockets {
			formatTableRow(s, widths, noColor)
		}
	}
}

func displaySummary(sockets []Socket, noColor bool) {
	stats := calculateStats(sockets)

	fmt.Printf("\nTCP CONNECTION SUMMARY:\n")
	fmt.Printf("Total connections: %d\n", stats.Total)
	fmt.Printf("IPv4 connections: %d\n", stats.IPv4Count)
	fmt.Printf("IPv6 connections: %d\n", stats.IPv6Count)
	fmt.Printf("Timestamp: %s\n", stats.Timestamp.Format("2006-01-02 15:04:05"))

	fmt.Println("\nBy State:")
	type stateCount struct {
		state string
		count int
	}
	stateCounts := make([]stateCount, 0, len(stats.ByState))
	for state, count := range stats.ByState {
		stateCounts = append(stateCounts, stateCount{state, count})
	}
	sort.Slice(stateCounts, func(i, j int) bool {
		return stateCounts[i].count > stateCounts[j].count
	})

	for _, sc := range stateCounts {
		coloredState := sc.state
		if !noColor {
			if cf, ok := stateColors[sc.state]; ok {
				coloredState = fmt.Sprintf(cf, sc.state)
			}
		}
		fmt.Printf("  %-15s: %d\n", coloredState, sc.count)
	}

	fmt.Println("\nTop Processes:")
	processes := make([]struct {
		name  string
		count int
	}, 0, len(stats.ByProcess))

	for name, count := range stats.ByProcess {
		processes = append(processes, struct {
			name  string
			count int
		}{name, count})
	}

	sort.Slice(processes, func(i, j int) bool {
		return processes[i].count > processes[j].count
	})

	for i, p := range processes {
		if i >= 10 {
			break
		}
		fmt.Printf("  %-30s: %d\n", p.name, p.count)
	}
}

func clearScreen() {
	fmt.Print("\033[H\033[2J")
}

type SignalHandler struct {
	ctx        context.Context
	cancel     context.CancelFunc
	signals    chan os.Signal
	reloadChan chan string
	done       chan struct{}
}

func NewSignalHandler() *SignalHandler {
	ctx, cancel := context.WithCancel(context.Background())
	handler := &SignalHandler{
		ctx:        ctx,
		cancel:     cancel,
		signals:    make(chan os.Signal, 2),
		reloadChan: make(chan string, 1),
		done:       make(chan struct{}),
	}

	signal.Notify(handler.signals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)

	go handler.handleSignals()
	return handler
}

func (s *SignalHandler) handleSignals() {
	defer close(s.done)

	for {
		select {
		case sig, ok := <-s.signals:
			if !ok {
				return
			}

			switch sig {
			case os.Interrupt, syscall.SIGTERM:
				fmt.Fprintf(os.Stderr, "\nReceived signal %v, shutting down...\n", sig)
				s.cancel()
				return
			case syscall.SIGHUP:
				fmt.Fprintf(os.Stderr, "\nReceived SIGHUP, reloading configuration...\n")
				select {
				case s.reloadChan <- "reload":
				default:
				}
			}
		case <-s.ctx.Done():
			return
		}
	}
}

func (s *SignalHandler) Context() context.Context {
	return s.ctx
}

func (s *SignalHandler) ReloadChan() <-chan string {
	return s.reloadChan
}

func (s *SignalHandler) Close() {
	signal.Stop(s.signals)
	close(s.signals)
	s.cancel()
	<-s.done
	close(s.reloadChan)
}

func loadConfig(filename string) (*Config, error) {
	if strings.TrimSpace(filename) == "" {
		return nil, &ConnectionError{Op: "read config", Path: filename, Err: errors.New("invalid config path")}
	}

	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, &ConnectionError{Op: "read config", Path: filename, Err: err}
	}

	var config Config
	if err := json.Unmarshal(data, &config); err != nil {
		return nil, &ConnectionError{Op: "parse config", Path: filename, Err: err}
	}

	config.ConfigFile = filename
	config.ApplyDefaults()
	if err := config.Validate(); err != nil {
		return nil, err
	}
	return &config, nil
}

func checkFileAccessibility(files ...string) error {
	for _, f := range files {
		if !safePath(f) {
			return &ConnectionError{Op: "access", Path: f, Err: errors.New("invalid path")}
		}
		if _, err := os.Stat(f); os.IsNotExist(err) {
			continue
		}
	}
	return nil
}

func createExporter(exportFile, format string) (Exporter, error) {
	switch format {
	case "json":
		return &StreamingJSONExporter{filePath: exportFile}, nil
	case "csv":
		return &CSVExporter{filePath: exportFile}, nil
	default:
		return nil, fmt.Errorf("unsupported export format: %s", format)
	}
}

func processCycle(ctx context.Context, cfg *Config, procManager *ProcessManager, dnsCache *DNSCache, fileReader FileReader, perfTracker *PerformanceTracker, logger *Logger) error {
	var sockets []Socket
	var errors []string
	var cycleErr error

	perfTracker.Measure("read_connections", func() {
		sockets, errors = readAllConnections(cfg.TCPFile, cfg.TCP6File, cfg.Verbose, cfg.MaxProcessAge, procManager, fileReader, logger)
	})

	if len(errors) > 0 {
		for _, e := range errors {
			logger.Error("%s", e)
		}
	}

	perfTracker.Measure("filter", func() {
		filteredSockets, err := filterSockets(sockets, cfg.State, cfg.LocalIP, cfg.RemoteIP, cfg.Process, cfg.Port)
		if err != nil {
			cycleErr = err
			logger.Error("Filter error: %v", err)
			return
		}
		sockets = filteredSockets
	})

	if cycleErr != nil {
		return cycleErr
	}
	if len(errors) > 0 {
		return fmt.Errorf("incomplete collection: %s", strings.Join(errors, "; "))
	}
	perfTracker.Measure("sort", func() {
		sockets = sortSockets(sockets, cfg.SortBy)
	})

	if cfg.Resolve {
		perfTracker.Measure("dns_resolve", func() {
			if err := resolveHosts(ctx, sockets, cfg.ResolveTimeout, cfg.MaxConcurrentDNS, dnsCache, logger); err != nil {
				logger.Warn("DNS resolution incomplete: %v", err)
			}
		})
	}

	if cfg.ExportFile != "" {
		perfTracker.Measure("export", func() {
			exporter, err := createExporter(cfg.ExportFile, cfg.ExportFormat)
			if err != nil {
				cycleErr = err
				logger.Error("Export error: %v", err)
				return
			}
			stats := calculateStats(sockets)
			if err := exporter.Export(sockets, stats); err != nil {
				cycleErr = err
				logger.Error("Export error: %v", err)
			} else {
				logger.Debug("Exported %d connections to %s", len(sockets), cfg.ExportFile)
			}
		})
	}

	if cycleErr != nil {
		return cycleErr
	}
	if cfg.Summary {
		displaySummary(sockets, cfg.NoColor)
	} else {
		displayConnections(sockets, cfg.Format, cfg.NoColor, cfg.WatchInterval > 0, cfg.ShowStats)
	}

	if cfg.Verbose {
		measurements := perfTracker.GetMeasurements()
		hits, misses := procManager.GetStats()

		fmt.Println("\nPerformance Metrics:")
		for op, duration := range measurements {
			fmt.Printf("  %s: %v\n", op, duration)
		}

		if hits+misses > 0 {
			hitRate := float64(hits) / float64(hits+misses) * 100
			fmt.Printf("  process_cache: hits=%d misses=%d hit_rate=%.1f%%\n", hits, misses, hitRate)
		}
	}

	return nil
}

func runApplication(ctx context.Context, cfg *Config) error {
	logger := NewLogger(cfg.Verbose)
	fileReader := &OSFileReader{}
	procManager := NewProcessManager(fileReader, logger)
	dnsCache := NewDNSCache(5*time.Minute, 1000)
	perfTracker := NewPerformanceTracker()
	signalHandler := NewSignalHandler()
	defer signalHandler.Close()

	var currentConfig = cfg
	var configMutex sync.RWMutex

	if currentConfig.WatchInterval > 0 {
		fmt.Fprintf(os.Stderr, "Monitoring TCP connections every %v. Press Ctrl+C to stop.\n", currentConfig.WatchInterval)
	}

	var lastRun time.Time
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-signalHandler.ReloadChan():
			if currentConfig.ConfigFile != "" {
				newConfig, err := loadConfig(currentConfig.ConfigFile)
				if err != nil {
					logger.Error("Failed to reload config: %v", err)
					continue
				}
				configMutex.Lock()
				currentConfig = newConfig
				configMutex.Unlock()
				logger.Info("Configuration reloaded")
			}
		default:
			configMutex.RLock()
			watchInterval := currentConfig.WatchInterval
			configMutex.RUnlock()

			if watchInterval > 0 && watchInterval < MinWatchInterval {
				if time.Since(lastRun) < MinWatchInterval {
					time.Sleep(MinWatchInterval - time.Since(lastRun))
				}
			}

			if watchInterval > 0 && currentConfig.Format == "table" {
				clearScreen()
			}

			configMutex.RLock()
			err := processCycle(ctx, currentConfig, procManager, dnsCache, fileReader, perfTracker, logger)
			configMutex.RUnlock()

			if err != nil {
				return err
			}

			if watchInterval <= 0 {
				return nil
			}

			lastRun = time.Now()
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(watchInterval):
			}
		}
	}
}

func main() {
	if runtime.GOOS != "linux" {
		fmt.Fprintln(os.Stderr, "This program requires Linux /proc filesystem")
		os.Exit(1)
	}

	tcpFile := flag.String("tcp-file", DefaultTCPFile, "Path to TCP file")
	tcp6File := flag.String("tcp6-file", DefaultTCP6File, "Path to TCP6 file")
	watchInterval := flag.Duration("watch", DefaultWatchInterval, "Refresh interval")
	state := flag.String("state", "", "Filter by state (ESTABLISHED, LISTEN, ...)")
	localIP := flag.String("local-ip", "", "Filter by local IP or subnet")
	remoteIP := flag.String("remote-ip", "", "Filter by remote IP or subnet")
	port := flag.Int("port", 0, "Filter by local or remote port")
	process := flag.String("process", "", "Filter by process substring")
	sortBy := flag.String("sort", "state", "Sort by: state, local_ip, remote_ip, port, process")
	format := flag.String("format", "table", "Output format: table, json, csv")
	noColor := flag.Bool("no-color", false, "Disable colored output")
	verbose := flag.Bool("verbose", false, "Verbose logging")
	resolve := flag.Bool("resolve", false, "Resolve remote IPs to hostnames")
	resolveTimeout := flag.Duration("resolve-timeout", DefaultResolveTimeout, "DNS resolve timeout")
	maxConcurrentDNS := flag.Int("max-dns", DefaultMaxConcurrentDNS, "Maximum concurrent DNS lookups")
	showStats := flag.Bool("stats", false, "Show statistics in output")
	summary := flag.Bool("summary", false, "Show summary only")
	configFile := flag.String("config", "", "Configuration file (JSON)")
	maxProcessAge := flag.Duration("max-process-age", DefaultMaxProcessAge, "Maximum age of process cache")
	batchSize := flag.Int("batch-size", DefaultBatchSize, "Batch size for processing")
	exportFile := flag.String("export", "", "Export to file")
	exportFormat := flag.String("export-format", "json", "Export format: json, csv")
	flag.Parse()

	var config *Config
	if *configFile != "" {
		var err error
		config, err = loadConfig(*configFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading config file: %v\n", err)
			os.Exit(1)
		}
	} else {
		config = &Config{
			TCPFile:          *tcpFile,
			TCP6File:         *tcp6File,
			WatchInterval:    *watchInterval,
			State:            *state,
			LocalIP:          *localIP,
			RemoteIP:         *remoteIP,
			Port:             *port,
			Process:          *process,
			SortBy:           *sortBy,
			Format:           *format,
			NoColor:          *noColor,
			Verbose:          *verbose,
			ShowStats:        *showStats,
			Resolve:          *resolve,
			ResolveTimeout:   *resolveTimeout,
			Summary:          *summary,
			MaxProcessAge:    *maxProcessAge,
			MaxConcurrentDNS: *maxConcurrentDNS,
			BatchSize:        *batchSize,
			ExportFile:       *exportFile,
			ExportFormat:     *exportFormat,
		}
		config.ApplyDefaults()
	}

	if err := config.Validate(); err != nil {
		fmt.Fprintf(os.Stderr, "Configuration error: %v\n", err)
		os.Exit(1)
	}

	if err := checkFileAccessibility(config.TCPFile, config.TCP6File); err != nil {
		fmt.Fprintf(os.Stderr, "File access error: %v\n", err)
		os.Exit(1)
	}

	signalHandler := NewSignalHandler()
	ctx := signalHandler.Context()

	if err := runApplication(ctx, config); err != nil {
		fmt.Fprintf(os.Stderr, "Application error: %v\n", err)
		os.Exit(1)
	}
}
