package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/bits"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	zone  = "t.example.com"
	alive = 30 * time.Second
)

var contenders = []string{"ferrox", "turbo", "rust"}

func isEngine(name string) bool {
	if name == "ref" {
		return true
	}
	for _, contender := range contenders {
		if name == contender {
			return true
		}
	}
	return false
}

func selected(p *pairConfig) ([]string, error) {
	names := p.engines
	if len(names) == 0 {
		names = contenders
	}
	for _, name := range names {
		if name == "ref" || !isEngine(name) {
			return nil, fmt.Errorf("unknown contender %q", name)
		}
	}
	return names, nil
}

func main() {
	log.SetFlags(log.Ltime | log.Lmicroseconds)
	log.SetPrefix("slipstream-parity: ")
	if len(os.Args) < 2 {
		log.Fatal("usage: slipstream-parity <pair|parity|bench|features> [flags]")
	}
	role := os.Args[1]
	fs := flag.NewFlagSet(role, flag.ExitOnError)
	switch role {
	case "features":
		runFeatures(os.Args[2:])
	case "pair":
		p := pairFlags(fs)
		fs.Parse(os.Args[2:])
		report, err := runPair(p())
		if err != nil {
			log.Fatal(err)
		}
		emit(report)
	case "bench":
		p := pairFlags(fs)
		minSpeed := fs.Float64("min-speed", 1, "fail when the reference's warm median over ours falls below this")
		minCPU := fs.Float64("min-cpu-ratio", 1, "fail when the reference's CPU over ours falls below this")
		minMem := fs.Float64("min-mem-ratio", 1, "fail when the reference's resident anonymous memory over ours falls below this")
		minQuery := fs.Float64("min-query-ratio", 1, "fail when the reference's queries per KiB over ours falls below this")
		fs.Parse(os.Args[2:])
		runBench(p(), *minSpeed, *minCPU, *minMem, *minQuery)
	case "parity":
		p := pairFlags(fs)
		fs.Parse(os.Args[2:])
		runParity(p())
	default:
		log.Fatalf("unknown role %q", role)
	}
}

type pairConfig struct {
	ferrox  string
	refDir  string
	cert    string
	key     string
	server  string
	client  string
	engines []string
	sizes   []int
	trials  int
	logDir  string
}

func pairFlags(fs *flag.FlagSet) func() *pairConfig {
	ferrox := fs.String("ferrox", "target/release/ferrox-app", "ferrox-app binary")
	refDir := fs.String("ref-dir", "target/slipstream-ref", "official SlipStream binaries and certificates")
	cert := fs.String("cert", "", "server certificate PEM path (default <ref-dir>/cert.pem)")
	key := fs.String("key", "", "server private key PEM path (default <ref-dir>/key.pem)")
	server := fs.String("server", "ferrox", "ref or a registered implementation")
	client := fs.String("client", "ferrox", "ref or a registered implementation")
	engines := fs.String("engines", "", "comma-separated contenders; empty means every registered one")
	sizes := fs.String("sizes", "4096,102400", "fetch sizes in bytes")
	trials := fs.Int("trials", 4, "fetches per size after the cold fetches")
	logDir := fs.String("log", "target/slipstream-parity", "child logs")
	return func() *pairConfig {
		p := &pairConfig{ferrox: *ferrox, refDir: *refDir, cert: *cert, key: *key, server: *server, client: *client, trials: *trials, logDir: *logDir}
		for _, name := range strings.Split(*engines, ",") {
			if name = strings.TrimSpace(name); name != "" {
				p.engines = append(p.engines, name)
			}
		}
		for _, size := range strings.Split(*sizes, ",") {
			if n, err := strconv.Atoi(strings.TrimSpace(size)); err == nil && n > 0 {
				p.sizes = append(p.sizes, n)
			}
		}
		return p
	}
}

type sizeResult struct {
	Size   int     `json:"size"`
	WarmMS float64 `json:"warm_ms"`
	Speed  float64 `json:"speed_mib_s"`
}

type report struct {
	Pair      string       `json:"pair"`
	Digest    string       `json:"digest"`
	ColdMS    float64      `json:"cold_ms"`
	WarmMS    float64      `json:"warm_ms"`
	Sizes     []sizeResult `json:"sizes"`
	SpeedMB   float64      `json:"speed_mib_s"`
	KB        float64      `json:"kb"`
	Queries   int64        `json:"queries"`
	UpBytes   int64        `json:"up_bytes"`
	DownBytes int64        `json:"down_bytes"`
	CPUTime   float64      `json:"cpu_ms"`
	CPUTotal  float64      `json:"cpu_total_ms,omitempty"`
	CPUBase   float64      `json:"cpu_baseline_ms,omitempty"`
	MemKiB    int64        `json:"mem_kib"`
	RSSKiB    int64        `json:"rss_kib"`
}

func emit(r report) {
	line, _ := json.Marshal(r)
	fmt.Println(string(line))
}

type process struct {
	cmd     *exec.Cmd
	done    chan struct{}
	waitErr error
	once    sync.Once
}

func spawnQuiet(logDir, name, bin string, args ...string) (*process, error) {
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		return nil, err
	}
	cmd := exec.Command(bin, args...)
	stderr, err := os.Create(filepath.Join(logDir, name+".stderr.log"))
	if err != nil {
		return nil, err
	}
	stdout, err := os.Create(filepath.Join(logDir, name+".stdout.log"))
	if err != nil {
		return nil, err
	}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &process{cmd: cmd, done: make(chan struct{})}
	go func() {
		p.waitErr = cmd.Wait()
		close(p.done)
	}()
	return p, nil
}

func (p *process) alive() error {
	select {
	case <-p.done:
		if p.waitErr == nil {
			return errors.New("exited")
		}
		return p.waitErr
	default:
		return nil
	}
}

func (p *process) stop() {
	p.once.Do(func() {
		_ = p.cmd.Process.Signal(os.Interrupt)
		select {
		case <-p.done:
		case <-time.After(3 * time.Second):
			_ = p.cmd.Process.Kill()
			<-p.done
		}
	})
}

func (p *process) usage() (time.Duration, int64) { return childUsage(p.cmd) }

func waitLog(logDir, name, needle string, within time.Duration) error {
	path := filepath.Join(logDir, name)
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if raw, err := os.ReadFile(path); err == nil && strings.Contains(string(raw), needle) {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("%s never printed %q", path, needle)
}

func waitTCP(addr string, within time.Duration) error {
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			return conn.Close()
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("%s never accepted a connection", addr)
}

func runPair(p *pairConfig) (report, error) { return runPairMode(p, false) }

func runPairBaseline(p *pairConfig) (report, error) { return runPairMode(p, true) }

func runPairMode(p *pairConfig, baseline bool) (report, error) {
	if !isEngine(p.server) {
		return report{}, fmt.Errorf("-server names unknown implementation %q", p.server)
	}
	if !isEngine(p.client) {
		return report{}, fmt.Errorf("-client names unknown implementation %q", p.client)
	}
	if len(p.sizes) == 0 {
		return report{}, fmt.Errorf("-sizes names no size")
	}
	name := p.server + "-server/" + p.client + "-client"
	logCopy := *p
	logCopy.logDir = filepath.Join(p.logDir, p.server+"-server-"+p.client+"-client")
	p = &logCopy
	ferrox, err := filepath.Abs(p.ferrox)
	if err != nil {
		return report{}, err
	}
	refDir, err := filepath.Abs(p.refDir)
	if err != nil {
		return report{}, err
	}
	certPath := p.cert
	if certPath == "" {
		certPath = filepath.Join(refDir, "cert.pem")
	}
	keyPath := p.key
	if keyPath == "" {
		keyPath = filepath.Join(refDir, "key.pem")
	}
	certPath, err = filepath.Abs(certPath)
	if err != nil {
		return report{}, err
	}
	keyPath, err = filepath.Abs(keyPath)
	if err != nil {
		return report{}, err
	}

	workDir, err := os.MkdirTemp("", "slipstream-parity-")
	if err != nil {
		return report{}, err
	}
	defer os.RemoveAll(workDir)

	originAddr, closeOrigin, err := startOrigin()
	if err != nil {
		return report{}, err
	}
	defer closeOrigin()

	serverAddr, serverPeer, err := startServer(p, ferrox, refDir, certPath, keyPath, originAddr, workDir)
	if err != nil {
		return report{}, err
	}

	relay, err := startRelay(serverAddr)
	if err != nil {
		serverPeer.stop()
		return report{}, err
	}

	clientAddr, clientPeer, err := startClient(p, ferrox, refDir, relay.addr(), originAddr, workDir)
	if err != nil {
		relay.stop()
		serverPeer.stop()
		return report{}, err
	}

	stopAll := func() {
		clientPeer.stop()
		relay.stop()
		serverPeer.stop()
	}
	defer stopAll()

	preflight, err := fetch(clientAddr, p.sizes[0])
	if err != nil {
		return report{}, fmt.Errorf("%s: preflight fetch: %w", name, err)
	}
	if preflight.digest() != digestFor(p.sizes[0]) {
		return report{}, fmt.Errorf("%s: preflight payload mismatch", name)
	}
	relay.reset()
	if baseline {
		stopAll()
		cpu := time.Duration(0)
		for _, peer := range []*process{serverPeer, clientPeer} {
			peerCPU, _ := peer.usage()
			cpu += peerCPU
		}
		return report{Pair: name, CPUTime: float64(cpu.Microseconds()) / 1000}, nil
	}

	const coldFetches = 3
	coldMSs := make([]float64, 0, coldFetches)
	var cold fetched
	for i := 0; i < coldFetches; i++ {
		started := time.Now()
		got, err := fetch(clientAddr, p.sizes[0])
		elapsed := float64(time.Since(started).Microseconds()) / 1000
		if err != nil {
			return report{}, fmt.Errorf("%s: cold fetch: %w", name, err)
		}
		if got.digest() != digestFor(p.sizes[0]) {
			return report{}, fmt.Errorf("%s: cold payload mismatch", name)
		}
		if i == 0 {
			cold = got
		}
		coldMSs = append(coldMSs, elapsed)
	}
	sort.Float64s(coldMSs)
	coldMS := coldMSs[len(coldMSs)/2]

	warm := make(map[int][]float64, len(p.sizes))
	totalBytes := coldFetches * cold.size
	trials := max(p.trials-1, 1)
	for _, size := range p.sizes {
		for trial := 0; trial < trials; trial++ {
			got, err := fetch(clientAddr, size)
			if err != nil {
				return report{}, fmt.Errorf("%s: %d-byte fetch: %w", name, size, err)
			}
			if got.digest() != digestFor(size) {
				return report{}, fmt.Errorf("%s: %d-byte payload mismatch", name, size)
			}
			warm[size] = append(warm[size], got.ms)
			totalBytes += size
		}
	}
	results := make([]sizeResult, 0, len(p.sizes))
	var totals float64
	weights := 0
	for _, size := range p.sizes {
		values := warm[size]
		sort.Float64s(values)
		median := values[len(values)/2]
		results = append(results, sizeResult{
			Size: size, WarmMS: median,
			Speed: (float64(size) / (1 << 20)) / (median / 1000),
		})
		totals += median * float64(len(values))
		weights += len(values)
	}
	warmOverall := coldMS
	if weights > 0 {
		warmOverall = totals / float64(weights)
	}

	counters := relay.snapshot()
	var mem int64
	serverMem, serverOK := anonymousKiB(serverPeer)
	clientMem, clientOK := anonymousKiB(clientPeer)
	if serverOK && clientOK {
		mem = serverMem + clientMem
	}
	stopAll()

	cpu := time.Duration(0)
	var rss int64
	for _, peer := range []*process{serverPeer, clientPeer} {
		peerCPU, peerRSS := peer.usage()
		cpu += peerCPU
		rss += peerRSS
	}
	kb := float64(totalBytes) / 1024
	queriesPerKB := 0.0
	if kb > 0 {
		queriesPerKB = float64(counters.Queries) / kb
	}
	seconds := warmOverall / 1000
	return report{
		Pair:      name,
		Digest:    cold.digest(),
		ColdMS:    coldMS,
		WarmMS:    warmOverall,
		Sizes:     results,
		SpeedMB:   (kb / 1024) / seconds,
		KB:        queriesPerKB,
		Queries:   counters.Queries,
		UpBytes:   counters.Up,
		DownBytes: counters.Down,
		CPUTime:   float64(cpu.Microseconds()) / 1000,
		MemKiB:    mem,
		RSSKiB:    rss,
	}, nil
}

func engineBinary(refDir, engine, role string) string {
	if engine == "ref" {
		return filepath.Join(refDir, "slipstream-"+role)
	}
	return filepath.Join(refDir, "slipstream-"+engine+"-"+role)
}

func startServer(p *pairConfig, ferrox, refDir, cert, key, origin, workDir string) (string, *process, error) {
	if p.server == "ref" {
		port, err := freeUDPPort()
		if err != nil {
			return "", nil, err
		}
		bin := engineBinary(refDir, p.server, "server")
		peer, err := spawnQuiet(p.logDir, "server", bin,
			fmt.Sprintf("--dns-listen-port=%d", port),
			"--dns-listen-address=127.0.0.1",
			"--target-address="+origin,
			"--cert="+cert,
			"--key="+key,
			"--domain="+zone,
		)
		if err != nil {
			return "", nil, err
		}
		time.Sleep(300 * time.Millisecond)
		if err := peer.alive(); err != nil {
			peer.stop()
			return "", nil, fmt.Errorf("reference server exited: %w", err)
		}
		return fmt.Sprintf("127.0.0.1:%d", port), peer, nil
	}
	if p.server != "ferrox" {
		port, err := freeUDPPort()
		if err != nil {
			return "", nil, err
		}
		bin := engineBinary(refDir, p.server, "server")
		peer, err := spawnQuiet(p.logDir, "server", bin,
			"--dns-listen-host=127.0.0.1",
			fmt.Sprintf("--dns-listen-port=%d", port),
			"--target-address="+origin,
			"--cert="+cert,
			"--key="+key,
			"--domain="+zone,
		)
		if err != nil {
			return "", nil, err
		}
		time.Sleep(300 * time.Millisecond)
		if err := peer.alive(); err != nil {
			peer.stop()
			return "", nil, fmt.Errorf("%s server exited: %w", p.server, err)
		}
		return fmt.Sprintf("127.0.0.1:%d", port), peer, nil
	}
	port, err := freeUDPPort()
	if err != nil {
		return "", nil, err
	}
	config := map[string]any{
		"inbounds": []any{map[string]any{
			"listen": "127.0.0.1", "port": port, "protocol": "slipstream",
			"settings": map[string]any{
				"domain": zone, "targetAddress": origin, "cert": cert, "key": key,
			},
		}},
		"outbounds": []any{map[string]any{"protocol": "freedom"}},
	}
	path := filepath.Join(workDir, "server.json")
	if err := writeJSON(path, config); err != nil {
		return "", nil, err
	}
	if out, err := exec.Command(ferrox, "-test", "-c", path).CombinedOutput(); err != nil {
		return "", nil, fmt.Errorf("ferrox server config refused: %v: %s", err, out)
	}
	peer, err := spawnQuiet(p.logDir, "server", ferrox, "run", "-c", path)
	if err != nil {
		return "", nil, err
	}
	time.Sleep(300 * time.Millisecond)
	if err := peer.alive(); err != nil {
		peer.stop()
		return "", nil, fmt.Errorf("ferrox server exited: %w", err)
	}
	return fmt.Sprintf("127.0.0.1:%d", port), peer, nil
}

func startClient(p *pairConfig, ferrox, refDir, relayAddr, origin, workDir string) (string, *process, error) {
	port, err := freeTCPPort()
	if err != nil {
		return "", nil, err
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	if p.client == "ref" {
		bin := engineBinary(refDir, p.client, "client")
		args := []string{
			fmt.Sprintf("--tcp-listen-port=%d", port),
			"--resolver=" + relayAddr,
			"--domain=" + zone,
		}
		var peer *process
		wait := func() error { return waitTCP(addr, 15*time.Second) }
		if _, lookErr := exec.LookPath("stdbuf"); lookErr == nil {
			peer, err = spawnQuiet(p.logDir, "client", "stdbuf", append([]string{"-oL", bin}, args...)...)
			wait = func() error {
				return waitLog(p.logDir, "client.stdout.log", "Listening on port", 15*time.Second)
			}
		} else {
			peer, err = spawnQuiet(p.logDir, "client", bin, args...)
		}
		if err != nil {
			return "", nil, err
		}
		if err := wait(); err != nil {
			peer.stop()
			return "", nil, err
		}
		if err := peer.alive(); err != nil {
			peer.stop()
			return "", nil, fmt.Errorf("reference client exited: %w", err)
		}
		return addr, peer, nil
	}
	if p.client != "ferrox" {
		bin := engineBinary(refDir, p.client, "client")
		peer, err := spawnQuiet(p.logDir, "client", bin,
			"--tcp-listen-host=127.0.0.1",
			fmt.Sprintf("--tcp-listen-port=%d", port),
			"--resolver="+relayAddr,
			"--domain="+zone,
		)
		if err != nil {
			return "", nil, err
		}
		if err := waitTCP(addr, 15*time.Second); err != nil {
			peer.stop()
			return "", nil, err
		}
		if err := peer.alive(); err != nil {
			peer.stop()
			return "", nil, fmt.Errorf("%s client exited: %w", p.client, err)
		}
		return addr, peer, nil
	}
	originHost, originPortText, err := net.SplitHostPort(origin)
	if err != nil {
		return "", nil, err
	}
	originPort, err := strconv.Atoi(originPortText)
	if err != nil {
		return "", nil, err
	}
	relayHost, relayPortText, err := net.SplitHostPort(relayAddr)
	if err != nil {
		return "", nil, err
	}
	relayPort, err := strconv.Atoi(relayPortText)
	if err != nil {
		return "", nil, err
	}
	config := map[string]any{
		"inbounds": []any{map[string]any{
			"listen": "127.0.0.1", "port": port, "protocol": "dokodemo-door",
			"settings": map[string]any{
				"network": "tcp", "address": originHost, "port": originPort,
			},
		}},
		"outbounds": []any{map[string]any{
			"protocol": "slipstream",
			"settings": map[string]any{
				"domain": zone, "address": relayHost, "port": relayPort,
				"resolvers": []any{relayAddr},
			},
		}},
	}
	path := filepath.Join(workDir, "client.json")
	if err := writeJSON(path, config); err != nil {
		return "", nil, err
	}
	if out, err := exec.Command(ferrox, "-test", "-c", path).CombinedOutput(); err != nil {
		return "", nil, fmt.Errorf("ferrox client config refused: %v: %s", err, out)
	}
	peer, err := spawnQuiet(p.logDir, "client", ferrox, "run", "-c", path)
	if err != nil {
		return "", nil, err
	}
	if err := waitTCP(addr, 15*time.Second); err != nil {
		peer.stop()
		return "", nil, err
	}
	if err := peer.alive(); err != nil {
		peer.stop()
		return "", nil, fmt.Errorf("ferrox client exited: %w", err)
	}
	return addr, peer, nil
}

func writeJSON(path string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o600)
}

func freeUDPPort() (int, error) {
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := socket.LocalAddr().(*net.UDPAddr).Port
	return port, socket.Close()
}

func freeTCPPort() (int, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := listener.Addr().(*net.TCPAddr).Port
	return port, listener.Close()
}

func startOrigin() (string, func(), error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go serveOrigin(conn)
		}
	}()
	return listener.Addr().String(), func() { _ = listener.Close() }, nil
}

func serveOrigin(conn net.Conn) {
	defer conn.Close()
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return
	}
	n, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil || n < 0 || n > 1<<24 {
		return
	}
	body := pattern(n)
	for len(body) > 0 {
		wrote, err := conn.Write(body)
		if err != nil {
			return
		}
		body = body[wrote:]
	}
	_, _ = io.Copy(io.Discard, conn)
}

type relayHop struct {
	client net.Addr
	txid   uint16
}

type relayCounters struct {
	Queries int64
	Up      int64
	Down    int64
}

type relay struct {
	front                                net.PacketConn
	back                                 *net.UDPConn
	mu                                   sync.Mutex
	pending                              map[uint16]relayHop
	next                                 uint16
	queries, answers, upBytes, downBytes atomic.Int64
	wg                                   sync.WaitGroup
	stopOnce                             sync.Once
}

func startRelay(serverAddr string) (*relay, error) {
	target, err := net.ResolveUDPAddr("udp", serverAddr)
	if err != nil {
		return nil, err
	}
	front, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	back, err := net.DialUDP("udp", nil, target)
	if err != nil {
		_ = front.Close()
		return nil, err
	}
	r := &relay{front: front, back: back, pending: map[uint16]relayHop{}}
	r.wg.Add(2)
	go func() { defer r.wg.Done(); r.forward() }()
	go func() { defer r.wg.Done(); r.reply() }()
	return r, nil
}

func (r *relay) addr() string { return r.front.LocalAddr().String() }

func (r *relay) forward() {
	buf := make([]byte, 65535)
	for {
		n, client, err := r.front.ReadFrom(buf)
		if err != nil {
			return
		}
		if n < 12 {
			continue
		}
		r.mu.Lock()
		for range 65536 {
			r.next++
			if _, used := r.pending[r.next]; !used {
				break
			}
		}
		id := r.next
		original := binary.BigEndian.Uint16(buf[:2])
		r.pending[id] = relayHop{client: client, txid: original}
		r.mu.Unlock()
		msg := append([]byte(nil), buf[:n]...)
		binary.BigEndian.PutUint16(msg, id)
		if _, err := r.back.Write(msg); err != nil {
			return
		}
		r.queries.Add(1)
		r.upBytes.Add(int64(n))
	}
}

func (r *relay) reply() {
	buf := make([]byte, 65535)
	for {
		n, err := r.back.Read(buf)
		if err != nil {
			return
		}
		if n < 12 {
			continue
		}
		id := binary.BigEndian.Uint16(buf[:2])
		r.mu.Lock()
		hop, ok := r.pending[id]
		delete(r.pending, id)
		r.mu.Unlock()
		if !ok {
			continue
		}
		msg := append([]byte(nil), buf[:n]...)
		binary.BigEndian.PutUint16(msg, hop.txid)
		_, _ = r.front.WriteTo(msg, hop.client)
		r.answers.Add(1)
		r.downBytes.Add(int64(n))
	}
}

func (r *relay) reset() {
	r.queries.Store(0)
	r.upBytes.Store(0)
	r.downBytes.Store(0)
}

func (r *relay) snapshot() relayCounters {
	return relayCounters{
		Queries: r.queries.Load(),
		Up:      r.upBytes.Load(),
		Down:    r.downBytes.Load(),
	}
}

func (r *relay) stop() {
	r.stopOnce.Do(func() {
		_ = r.front.Close()
		_ = r.back.Close()
		r.wg.Wait()
	})
}

type fetched struct {
	size int
	ms   float64
	sum  []byte
}

func (f fetched) digest() string { return digestOf(f.sum) }

func fetch(clientAddr string, size int) (fetched, error) {
	deadline := time.Now().Add(alive)
	var last error
	for time.Now().Before(deadline) {
		got, err := fetchOnce(clientAddr, size)
		if err == nil {
			return got, nil
		}
		last = err
		time.Sleep(100 * time.Millisecond)
	}
	if last == nil {
		last = errors.New("fetch deadline exceeded")
	}
	return fetched{}, last
}

func fetchOnce(clientAddr string, size int) (fetched, error) {
	conn, err := net.DialTimeout("tcp", clientAddr, 5*time.Second)
	if err != nil {
		return fetched{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(alive))
	started := time.Now()
	if _, err := fmt.Fprintf(conn, "%d\n", size); err != nil {
		return fetched{}, err
	}
	body := make([]byte, size)
	if _, err := io.ReadFull(conn, body); err != nil {
		return fetched{}, err
	}
	ms := float64(time.Since(started).Microseconds()) / 1000
	if digestOf(body) != digestFor(size) {
		return fetched{}, fmt.Errorf("payload mismatch at %d bytes", size)
	}
	return fetched{size: size, ms: ms, sum: body}, nil
}

func pattern(n int) []byte {
	out := make([]byte, n)
	state := uint64(0x9e3779b97f4a7c15)
	for i := range out {
		state += 0x9e3779b97f4a7c15
		z := state
		z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
		z = (z ^ (z >> 27)) * 0x94d049bb133111eb
		out[i] = byte(z ^ (z >> 31))
	}
	return out
}

func digestOf(body []byte) string {
	var sum uint64
	for _, b := range body {
		sum = bits.RotateLeft64(sum, 5) ^ uint64(b)
	}
	return fmt.Sprintf("%016x", sum)
}

func digestFor(size int) string { return digestOf(pattern(size)) }

func benchNames(engines []string) []string {
	names := []string{"ref", "ferrox"}
	for _, name := range engines {
		found := false
		for _, known := range names {
			if known == name {
				found = true
				break
			}
		}
		if !found {
			names = append(names, name)
		}
	}
	return names
}

func runBench(p *pairConfig, minSpeed, minCPU, minMem, minQuery float64) {
	if len(p.sizes) == 0 {
		log.Fatal("-sizes names no size")
	}
	engines, err := selected(p)
	if err != nil {
		log.Fatal(err)
	}
	measured := make(map[string]report)
	for _, name := range benchNames(engines) {
		got, err := runPair(withPair(p, name, name))
		if err != nil {
			log.Fatal(err)
		}
		base, err := runPairBaseline(benchBasePair(p, name, name))
		if err != nil {
			log.Fatal(err)
		}
		got.CPUTotal = got.CPUTime
		got.CPUBase = base.CPUTime
		got.CPUTime = max(0, got.CPUTotal-got.CPUBase)
		if got.MemKiB <= 0 {
			log.Fatalf("no resident anonymous memory measurement for %s", name)
		}
		measured[name] = got
		emit(got)
	}
	ours := measured["ferrox"]
	for _, name := range engines {
		compName := "ref"
		comp := measured["ref"]
		if name != "ferrox" {
			compName = name
			comp = measured[name]
		}
		if comp.Digest != ours.Digest {
			log.Fatalf("payload digest diverged: %s %s ferrox %s", compName, comp.Digest, ours.Digest)
		}
		fmt.Printf("\n### ferrox vs %s\n", compName)
		cpu := ratio(comp.CPUTime, ours.CPUTime)
		mem := ratio(float64(comp.MemKiB), float64(ours.MemKiB))
		rss := ratio(float64(comp.RSSKiB), float64(ours.RSSKiB))
		table := func(label string, comparator, ours float64, ratio, floor float64) string {
			return fmt.Sprintf("| %s | %.2f | %.2f | %.2fx | %.2fx | %s |\n",
				label, comparator, ours, ratio, floor, verdict(ratio, floor))
		}
		fmt.Println("| metric | " + compName + " | ferrox | ratio | floor | verdict |")
		fmt.Println("| --- | --- | --- | --- | --- | --- |")
		cold := ratio(comp.ColdMS, ours.ColdMS)
		fmt.Print(table("cold start (ms)", comp.ColdMS, ours.ColdMS, cold, 1))
		var slow string
		for _, size := range ours.Sizes {
			var reference *sizeResult
			for i := range comp.Sizes {
				if comp.Sizes[i].Size == size.Size {
					reference = &comp.Sizes[i]
					break
				}
			}
			if reference == nil {
				log.Fatalf("%s did not fetch %d bytes", compName, size.Size)
			}
			speed := ratio(reference.WarmMS, size.WarmMS)
			fmt.Print(table(fmt.Sprintf("warm fetch %d B (ms)", size.Size), reference.WarmMS, size.WarmMS, speed, minSpeed))
			if speed < minSpeed && slow == "" {
				slow = fmt.Sprintf("ferrox is slower than %s at %d bytes: %.2fx, floor %.2fx", compName, size.Size, speed, minSpeed)
			}
		}
		fmt.Print(table("CPU after preflight, client+server (ms)", comp.CPUTime, ours.CPUTime, cpu, minCPU))
		fmt.Print(table("memory, resident anonymous (KiB, client+server)", float64(comp.MemKiB), float64(ours.MemKiB), mem, minMem))
		fmt.Printf("| peak RSS, client+server (KiB) | %.2f | %.2f | %.2fx | - | info |\n", float64(comp.RSSKiB), float64(ours.RSSKiB), rss)
		queries := ratio(comp.KB, ours.KB)
		fmt.Print(table("queries per KiB", comp.KB, ours.KB, queries, minQuery))
		if cold < 1 {
			log.Fatalf("ferrox started slower than %s: %.2fx", compName, cold)
		}
		if cpu < minCPU {
			log.Fatalf("ferrox used more CPU than %s: %.2fx, floor %.2fx", compName, cpu, minCPU)
		}
		if mem < minMem {
			log.Fatalf("ferrox used more resident anonymous memory than %s: %.2fx, floor %.2fx", compName, mem, minMem)
		}
		if queries < minQuery {
			log.Fatalf("ferrox used more queries per KiB than %s: %.2fx, floor %.2fx", compName, queries, minQuery)
		}
		if slow != "" {
			log.Fatal(slow)
		}
	}
}

func benchBasePair(p *pairConfig, server, client string) *pairConfig {
	copy := *withPair(p, server, client)
	copy.logDir = p.logDir + "-baseline-" + server + "-" + client
	return &copy
}

func runParity(p *pairConfig) {
	if len(p.sizes) == 0 {
		log.Fatal("-sizes names no size")
	}
	engines, err := selected(p)
	if err != nil {
		log.Fatal(err)
	}
	names := append([]string{"ref"}, engines...)
	pairs := make([][2]string, 0, len(names)*len(names))
	for _, server := range names {
		for _, client := range names {
			pairs = append(pairs, [2]string{server, client})
		}
	}
	want := digestFor(p.sizes[0])
	bad := 0
	fmt.Println("| pairing | cold start (ms) | warm fetch (ms) | queries | digest | verdict |")
	fmt.Println("| --- | --- | --- | --- | --- | --- |")
	for _, engine := range pairs {
		got, err := runPair(withPair(p, engine[0], engine[1]))
		if err != nil {
			fmt.Printf("| %s/%s | - | - | - | - | FAIL: %v |\n", engine[0], engine[1], err)
			bad++
			continue
		}
		ok := got.Digest == want
		verdict := "PASS"
		if !ok {
			verdict = "FAIL: payload diverged"
			bad++
		}
		fmt.Printf("| %s-server/%s-client | %.1f | %.1f | %d | %s | %s |\n",
			engine[0], engine[1], got.ColdMS, got.WarmMS, got.Queries, got.Digest, verdict)
		emit(got)
	}
	if bad > 0 {
		log.Fatalf("%d of %d pairings failed", bad, len(pairs))
	}
}

func withPair(p *pairConfig, server, client string) *pairConfig {
	copy := *p
	copy.server, copy.client = server, client
	return &copy
}

func ratio(ref, ours float64) float64 {
	if ours <= 0 {
		return 0
	}
	return ref / ours
}

func verdict(ratio, floor float64) string {
	if ratio >= floor {
		return "pass"
	}
	return "fail"
}
