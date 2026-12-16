// The DNS-methods comparison for row 101.
//
// Every peer is its own process behind one scripted recursive resolver: the
// pinned getlantern/soar client and server on one side, ferrox-app on the other.
// `parity` pairs all four combinations, so both cross pairs prove the wire is
// interoperable in both directions; `bench` drives the two same-engine pairs and
// reports cold start, 4 KiB and 100 KiB fetch times, CPU, resident anonymous
// memory and query economy, with peak RSS reported beside them.
//
// Run: go run . parity -ferrox ../../target/release/ferrox-app
package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"math/bits"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	soar "github.com/getlantern/soar"
)

const (
	zone  = "t.example.com"
	seed  = "7a5e9c1d2b3f4a6e8c0d1f2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e"
	alive = 30 * time.Second
)

var contenders = []string{"ferrox"}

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
	log.SetPrefix("soar-parity: ")
	if len(os.Args) < 2 {
		log.Fatal("usage: soar-parity <origin|relay|ref-server|ref-client|pair|bench|parity> [flags]")
	}
	role := os.Args[1]
	fs := flag.NewFlagSet(role, flag.ExitOnError)
	switch role {
	case "origin":
		runOrigin(fs)
	case "relay":
		to := fs.String("to", "", "server UDP address")
		stats := fs.String("stats", "", "write counters here every second and on SIGTERM")
		loss := fs.Int("loss", 0, "drop every Nth upstream query (0 = none)")
		verbose := fs.Bool("v", false, "log each query and answer")
		dump := fs.Bool("dump", false, "print the first query and answer as hex")
		fs.Parse(os.Args[2:])
		runRelay(*to, *stats, *loss, *verbose, *dump)
	case "ref-server":
		key := fs.String("seed", seed, "64-hex Ed25519 seed")
		fs.Parse(os.Args[2:])
		runRefServer(*key)
	case "ref-client":
		key := fs.String("publicKey", "", "64-hex Ed25519 public key")
		resolver := fs.String("resolver", "", "recursive resolver address")
		fs.Parse(os.Args[2:])
		runRefClient(*key, *resolver)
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
	server  string
	client  string
	engines []string
	sizes   []int
	trials  int
	logDir  string
}

func pairFlags(fs *flag.FlagSet) func() *pairConfig {
	ferrox := fs.String("ferrox", "target/release/ferrox-app", "ferrox-app binary")
	server := fs.String("server", "ferrox", "ref or a registered implementation")
	client := fs.String("client", "ferrox", "ref or a registered implementation")
	engines := fs.String("engines", "", "comma-separated contenders; empty means every registered one")
	sizes := fs.String("sizes", "4096,102400", "fetch sizes in bytes")
	trials := fs.Int("trials", 4, "fetches per size; the first is the cold start")
	logDir := fs.String("log", "target/soar-parity", "child logs")
	return func() *pairConfig {
		p := &pairConfig{ferrox: *ferrox, server: *server, client: *client, trials: *trials, logDir: *logDir}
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

// report is one pairing's measurement, printed as a single JSON line.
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
	MemKiB    int64        `json:"mem_kib"`
	RSSKiB    int64        `json:"rss_kib"`
}

func emit(r report) {
	line, _ := json.Marshal(r)
	fmt.Println(string(line))
}

// process is a child peer: its log, its exit state and, on unix, its rusage.
type process struct {
	cmd  *exec.Cmd
	done chan error
	once sync.Once
	addr string
	key  string
}

func start(logDir, name string, bin string, args ...string) (*process, error) {
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		return nil, err
	}
	return spawn(logDir, name, bin, args...)
}

// spawn starts a child whose stdout carries one JSON readiness line.
func spawn(logDir, name string, bin string, args ...string) (*process, error) {
	cmd := exec.Command(bin, args...)
	stderr, err := os.Create(filepath.Join(logDir, name+".stderr.log"))
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &process{cmd: cmd, done: make(chan error, 1)}
	go func() { p.done <- cmd.Wait() }()
	scanner := bufio.NewScanner(stdout)
	ready := make(chan struct{})
	go func() {
		if scanner.Scan() {
			var hello struct {
				Addr string `json:"addr"`
				Key  string `json:"publicKey"`
			}
			if json.Unmarshal(scanner.Bytes(), &hello) == nil {
				p.addr, p.key = hello.Addr, hello.Key
			}
		}
		close(ready)
		for scanner.Scan() {
		}
	}()
	select {
	case <-ready:
		return p, nil
	case err := <-p.done:
		return nil, fmt.Errorf("%s exited before it was ready: %w", name, err)
	case <-time.After(alive):
		return nil, fmt.Errorf("%s never reported ready", name)
	}
}

func (p *process) stop() {
	p.once.Do(func() {
		_ = p.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-p.done:
		case <-time.After(3 * time.Second):
			_ = p.cmd.Process.Kill()
			<-p.done
		}
	})
}

// spawnQuiet starts a child that reports readiness by opening its port.
func spawnQuiet(logDir, name, bin string, args ...string) (*process, error) {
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
	p := &process{cmd: cmd, done: make(chan error, 1)}
	go func() { p.done <- cmd.Wait() }()
	return p, nil
}

func (p *process) alive() error {
	select {
	case err := <-p.done:
		if err == nil {
			err = errors.New("exited")
		}
		return err
	default:
		return nil
	}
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

func (p *process) usage() (time.Duration, int64) { return childUsage(p.cmd) }

func runPair(p *pairConfig) (report, error) {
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
	ferrox, err := filepath.Abs(p.ferrox)
	if err != nil {
		return report{}, err
	}
	self, err := os.Executable()
	if err != nil {
		return report{}, err
	}
	dir, err := os.MkdirTemp("", "soar-parity-")
	if err != nil {
		return report{}, err
	}
	defer os.RemoveAll(dir)

	origin, err := start(p.logDir, "origin", self, "origin")
	if err != nil {
		return report{}, err
	}
	defer origin.stop()

	serverAddr, publicKey, serverPeer, err := startServer(p, self, ferrox, dir, origin.addr)
	if err != nil {
		return report{}, err
	}
	defer serverPeer.stop()

	statsPath := filepath.Join(dir, "relay.json")
	relayArgs := []string{"relay", "-to", serverAddr, "-stats", statsPath}
	if os.Getenv("SOAR_PARITY_RELAY_V") != "" {
		relayArgs = append(relayArgs, "-v")
	}
	relay, err := start(p.logDir, "relay", self, relayArgs...)
	if err != nil {
		return report{}, err
	}
	defer relay.stop()

	clientAddr, clientPeer, closeClient, err := startClient(p, self, ferrox, dir, relay.addr, publicKey)
	if err != nil {
		return report{}, err
	}
	defer func() {
		closeClient()
		clientPeer.stop()
	}()

	started := time.Now()
	cold, err := fetch(clientAddr, origin.addr, p.sizes[0])
	coldMS := float64(time.Since(started).Microseconds()) / 1000
	if err != nil {
		return report{}, fmt.Errorf("%s: cold fetch: %w", name, err)
	}
	digest := cold.digest()
	warm := make(map[int][]float64, len(p.sizes))
	total := cold.size
	trials := max(p.trials-1, 1)
	for _, size := range p.sizes {
		for trial := 0; trial < trials; trial++ {
			got, err := fetch(clientAddr, origin.addr, size)
			if err != nil {
				return report{}, fmt.Errorf("%s: %d-byte fetch: %w", name, size, err)
			}
			if got.digest() != digestFor(size) {
				return report{}, fmt.Errorf("%s: %d-byte payload mismatch", name, size)
			}
			warm[size] = append(warm[size], got.ms)
			total += size
		}
	}
	results := make([]sizeResult, 0, len(p.sizes))
	var totals float64
	var weights int
	for _, size := range p.sizes {
		values := warm[size]
		if len(values) == 0 {
			values = []float64{coldMS}
		}
		sort.Float64s(values)
		median := values[len(values)/2]
		results = append(results, sizeResult{Size: size, WarmMS: median, Speed: (float64(size) / (1 << 20)) / (median / 1000)})
		totals += median * float64(len(values))
		weights += len(values)
	}
	median := coldMS
	if weights > 0 {
		median = totals / float64(weights)
	}

	var mem int64
	serverMem, serverOK := anonymousKiB(serverPeer)
	clientMem, clientOK := anonymousKiB(clientPeer)
	if serverOK && clientOK {
		mem = serverMem + clientMem
	}
	relay.stop()
	clientPeer.stop()
	serverPeer.stop()
	var counters struct {
		Queries int64 `json:"queries"`
		Up      int64 `json:"up"`
		Down    int64 `json:"down"`
	}
	raw, err := os.ReadFile(statsPath)
	if err != nil {
		return report{}, fmt.Errorf("%s: read relay counters: %w", name, err)
	}
	if err := json.Unmarshal(raw, &counters); err != nil {
		return report{}, fmt.Errorf("%s: decode relay counters: %w", name, err)
	}
	cpu := time.Duration(0)
	var rss int64
	for _, peer := range []*process{serverPeer, clientPeer} {
		peerCPU, peerRSS := peer.usage()
		cpu += peerCPU
		rss += peerRSS
	}
	seconds := median / 1000
	kb := float64(total) / 1024
	queriesPerKB := float64(counters.Queries)
	if kb > 0 {
		queriesPerKB = float64(counters.Queries) / kb
	}
	return report{
		Pair:      name,
		Digest:    digest,
		ColdMS:    coldMS,
		WarmMS:    median,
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

func startServer(p *pairConfig, self, ferrox, dir, origin string) (string, string, *process, error) {
	if p.server == "ref" {
		peer, err := start(p.logDir, "server", self, "ref-server", "-seed", seed)
		if err != nil {
			return "", "", nil, err
		}
		return peer.addr, peer.key, peer, nil
	}
	port, err := freeUDPPort()
	if err != nil {
		return "", "", nil, err
	}
	config := map[string]any{
		"inbounds": []any{map[string]any{
			"listen": "127.0.0.1", "port": port, "protocol": "soar",
			"settings": map[string]any{"zone": zone, "seed": seed},
		}},
		"outbounds": []any{map[string]any{"protocol": "freedom"}},
	}
	path := filepath.Join(dir, "server.json")
	if err := writeJSON(path, config); err != nil {
		return "", "", nil, err
	}
	if out, err := exec.Command(ferrox, "-test", "-c", path).CombinedOutput(); err != nil {
		return "", "", nil, fmt.Errorf("ferrox server config refused: %v: %s", err, out)
	}
	peer, err := spawnQuiet(p.logDir, "server", ferrox, "run", "-c", path)
	if err != nil {
		return "", "", nil, err
	}
	time.Sleep(300 * time.Millisecond)
	if err := peer.alive(); err != nil {
		return "", "", nil, fmt.Errorf("ferrox server exited: %w", err)
	}
	return fmt.Sprintf("127.0.0.1:%d", port), publicKey(), peer, nil
}

func startClient(p *pairConfig, self, ferrox, dir, relay, publicKey string) (string, *process, func(), error) {
	host, portText, err := net.SplitHostPort(relay)
	if err != nil {
		return "", nil, nil, err
	}
	relayPort, _ := strconv.Atoi(portText)
	if p.client == "ref" {
		peer, err := start(p.logDir, "client", self, "ref-client", "-publicKey", publicKey, "-resolver", relay)
		if err != nil {
			return "", nil, nil, err
		}
		return peer.addr, peer, func() {}, nil
	}
	port, err := freeTCPPort()
	if err != nil {
		return "", nil, nil, err
	}
	config := map[string]any{
		"inbounds": []any{map[string]any{
			"listen": "127.0.0.1", "port": port, "protocol": "mixed",
		}},
		"outbounds": []any{map[string]any{
			"protocol": "soar",
			"settings": map[string]any{
				"zone": zone, "publicKey": publicKey,
				"address": host, "port": relayPort,
				"resolvers": []any{relay},
			},
		}},
	}
	path := filepath.Join(dir, "client.json")
	if err := writeJSON(path, config); err != nil {
		return "", nil, nil, err
	}
	if out, err := exec.Command(ferrox, "-test", "-c", path).CombinedOutput(); err != nil {
		return "", nil, nil, fmt.Errorf("ferrox client config refused: %v: %s", err, out)
	}
	peer, err := spawnQuiet(p.logDir, "client", ferrox, "run", "-c", path)
	if err != nil {
		return "", nil, nil, err
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	if err := waitTCP(addr, 15*time.Second); err != nil {
		return "", nil, nil, err
	}
	return addr, peer, func() {}, nil
}

func writeJSON(path string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o600)
}

func publicKey() string {
	raw, _ := hex.DecodeString(seed)
	priv := ed25519.NewKeyFromSeed(raw)
	return hex.EncodeToString(priv.Public().(ed25519.PublicKey))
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

// --- peers -------------------------------------------------------------

func runOrigin(fs *flag.FlagSet) {
	fs.Parse(os.Args[2:])
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("{\"addr\":%q}\n", listener.Addr().String())
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go serveOrigin(conn)
	}
}

// serveOrigin answers "N\n" with exactly N pattern bytes.
func serveOrigin(conn net.Conn) {
	defer conn.Close()
	log.Printf("origin: accepted %s", conn.RemoteAddr())
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		log.Printf("origin: read: %v", err)
		return
	}
	log.Printf("origin: request %q", strings.TrimSpace(line))
	n, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil || n < 0 || n > 1<<24 {
		log.Printf("origin: bad size %q", line)
		return
	}
	if _, err := conn.Write(pattern(n)); err != nil {
		log.Printf("origin: write: %v", err)
	}
	log.Printf("origin: sent %d B", n)
}

func runRelay(to, statsPath string, loss int, verbose, dump bool) {
	target, err := net.ResolveUDPAddr("udp", to)
	if err != nil {
		log.Fatal(err)
	}
	front, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	back, err := net.DialUDP("udp", nil, target)
	if err != nil {
		log.Fatal(err)
	}
	r := &relay{front: front, back: back, pending: map[uint16]hop{}, verbose: verbose, dump: dump}
	fmt.Printf("{\"addr\":%q}\n", front.LocalAddr().String())
	go r.reply()
	if statsPath != "" {
		go func() {
			for range time.Tick(time.Second) {
				raw, _ := json.Marshal(r.snapshot())
				_ = os.WriteFile(statsPath, raw, 0o600)
			}
		}()
	}
	if loss > 0 {
		log.Printf("dropping every %dth upstream query", loss)
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, os.Interrupt)
	go func() {
		<-stop
		stats := r.snapshot()
		if statsPath != "" {
			raw, _ := json.Marshal(stats)
			_ = os.WriteFile(statsPath, raw, 0o600)
		}
		os.Exit(0)
	}()
	r.forward(loss)
}

type hop struct {
	client net.Addr
	txid   uint16
	at     time.Time
}

type relay struct {
	front                                net.PacketConn
	back                                 *net.UDPConn
	mu                                   sync.Mutex
	pending                              map[uint16]hop
	next                                 uint16
	verbose                              bool
	dump                                 bool
	dumpedUp, dumpedDown                 atomic.Bool
	queries, answers, upBytes, downBytes atomic.Int64
}

func (r *relay) forward(loss int) {
	buf := make([]byte, 4096)
	seen := 0
	for {
		n, client, err := r.front.ReadFrom(buf)
		if err != nil {
			return
		}
		seen++
		if loss > 0 && seen%loss == 0 {
			continue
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
		original := binary.BigEndian.Uint16(buf)
		r.pending[id] = hop{client: client, txid: original, at: time.Now()}
		r.mu.Unlock()
		msg := append([]byte(nil), buf[:n]...)
		binary.BigEndian.PutUint16(msg, id)
		r.queries.Add(1)
		r.upBytes.Add(int64(n))
		if r.verbose {
			log.Printf("up %d B from %s id %#04x", n, client, id)
		}
		if r.dump && r.dumpedUp.CompareAndSwap(false, true) {
			log.Printf("first up: %x", msg)
		}
		if _, err := r.back.Write(msg); err != nil {
			return
		}
	}
}

func (r *relay) reply() {
	buf := make([]byte, 4096)
	for {
		n, err := r.back.Read(buf)
		if err != nil {
			return
		}
		if n < 12 {
			continue
		}
		id := binary.BigEndian.Uint16(buf)
		r.mu.Lock()
		h, ok := r.pending[id]
		delete(r.pending, id)
		r.mu.Unlock()
		if !ok {
			continue
		}
		msg := append([]byte(nil), buf[:n]...)
		binary.BigEndian.PutUint16(msg, h.txid)
		r.answers.Add(1)
		r.downBytes.Add(int64(n))
		if r.verbose {
			log.Printf("down %d B to %s id %#04x", n, h.client, id)
		}
		if r.dump && r.dumpedDown.CompareAndSwap(false, true) {
			log.Printf("first down: %x", msg)
		}
		_, _ = r.front.WriteTo(msg, h.client)
	}
}

func (r *relay) snapshot() map[string]int64 {
	return map[string]int64{
		"queries": r.queries.Load(),
		"answers": r.answers.Load(),
		"up":      r.upBytes.Load(),
		"down":    r.downBytes.Load(),
	}
}

func runRefServer(seedHex string) {
	raw, err := hex.DecodeString(seedHex)
	if err != nil || len(raw) != ed25519.SeedSize {
		log.Fatal("seed must be 64 hex characters")
	}
	priv := ed25519.NewKeyFromSeed(raw)
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		err := soar.Serve(ctx, socket, soar.ServerConfig{
			Zone:       zone,
			PrivateKey: priv,
			Logger:     logger(),
			Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if !isLoopback(addr) {
					return nil, fmt.Errorf("refused %s", addr)
				}
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			},
		})
		if err != nil {
			log.Printf("serve: %v", err)
		}
	}()
	fmt.Printf("{\"addr\":%q,\"publicKey\":%q}\n", socket.LocalAddr().String(),
		hex.EncodeToString(priv.Public().(ed25519.PublicKey)))
	select {}
}

func runRefClient(publicKey, resolver string) {
	pub, err := hex.DecodeString(publicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		log.Fatal("publicKey must be 64 hex characters")
	}
	client, err := soar.NewClient(soar.Config{
		Zone:      zone,
		ServerKey: ed25519.PublicKey(pub),
		Resolvers: []string{resolver},
		TCP:       "off",
		Logger:    logger(),
	})
	if err != nil {
		log.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("{\"addr\":%q}\n", listener.Addr().String())
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			target, err := socksAccept(conn)
			if err != nil {
				log.Printf("socks: %v", err)
				return
			}
			if !isLoopback(target) {
				log.Printf("socks: refused non-loopback %s", target)
				return
			}
			upstream, err := client.DialContext(context.Background(), "tcp", target)
			if err != nil {
				log.Printf("socks: dial %s: %v", target, err)
				_, _ = conn.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0})
				return
			}
			defer upstream.Close()
			if _, err := conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
				return
			}
			go io.Copy(upstream, conn)
			_, _ = io.Copy(conn, upstream)
		}()
	}
}

// logger keeps the reference quiet unless SOAR_PARITY_DEBUG is set.
func logger() *slog.Logger {
	if os.Getenv("SOAR_PARITY_DEBUG") == "" {
		return slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// --- fetch -------------------------------------------------------------

type fetched struct {
	size int
	ms   float64
	sum  []byte
}

func (f fetched) digest() string { return digestOf(f.sum) }

// fetch opens one SOCKS5 flow through the client peer, asks the origin for
// size bytes and reads them back.
func fetch(proxyAddr, originAddr string, size int) (fetched, error) {
	deadline := time.Now().Add(alive)
	var last error
	for time.Now().Before(deadline) {
		got, err := fetchOnce(proxyAddr, originAddr, size)
		if err == nil {
			return got, nil
		}
		last = err
		time.Sleep(100 * time.Millisecond)
	}
	return fetched{}, last
}

func fetchOnce(proxyAddr, originAddr string, size int) (fetched, error) {
	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		return fetched{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(alive))
	if err := socksConnect(conn, originAddr); err != nil {
		return fetched{}, err
	}
	started := time.Now()
	if _, err := fmt.Fprintf(conn, "%d\n", size); err != nil {
		return fetched{}, err
	}
	body := make([]byte, size)
	if _, err := io.ReadFull(conn, body); err != nil {
		return fetched{}, err
	}
	ms := float64(time.Since(started).Microseconds()) / 1000
	if digestOf(body) != digestOf(pattern(size)) {
		return fetched{}, fmt.Errorf("payload mismatch at %d bytes", size)
	}
	return fetched{size: size, ms: ms, sum: body}, nil
}

func socksConnect(conn net.Conn, target string) error {
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil {
		return fmt.Errorf("origin address %q is not IPv4", target)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return err
	}
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return err
	}
	if reply[0] != 5 || reply[1] != 0 {
		return fmt.Errorf("socks greeting: %v", reply)
	}
	request := append([]byte{5, 1, 0, 1}, ip.To4()...)
	request = binary.BigEndian.AppendUint16(request, uint16(port))
	if _, err := conn.Write(request); err != nil {
		return err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return err
	}
	if head[1] != 0 {
		return fmt.Errorf("socks connect: %v", head)
	}
	rest := make([]byte, 6)
	if head[3] == 1 {
		rest = rest[:6]
	} else if head[3] == 4 {
		rest = make([]byte, 18)
	}
	_, err = io.ReadFull(conn, rest)
	return err
}

func socksAccept(conn net.Conn) (string, error) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil {
		return "", err
	}
	if head[0] != 5 {
		return "", fmt.Errorf("socks version %d", head[0])
	}
	methods := make([]byte, head[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return "", err
	}
	if _, err := conn.Write([]byte{5, 0}); err != nil {
		return "", err
	}
	request := make([]byte, 4)
	if _, err := io.ReadFull(conn, request); err != nil {
		return "", err
	}
	if request[0] != 5 || request[1] != 1 {
		return "", fmt.Errorf("socks request %v", request)
	}
	var host string
	switch request[3] {
	case 1:
		ip := make([]byte, 4)
		if _, err := io.ReadFull(conn, ip); err != nil {
			return "", err
		}
		host = net.IP(ip).String()
	case 4:
		ip := make([]byte, 16)
		if _, err := io.ReadFull(conn, ip); err != nil {
			return "", err
		}
		host = net.IP(ip).String()
	default:
		name := make([]byte, 1)
		if _, err := io.ReadFull(conn, name); err != nil {
			return "", err
		}
		raw := make([]byte, name[0])
		if _, err := io.ReadFull(conn, raw); err != nil {
			return "", err
		}
		host = string(raw)
	}
	port := make([]byte, 2)
	if _, err := io.ReadFull(conn, port); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(port)))), nil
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

// digestOf folds the payload with a 64-bit sum, enough to catch a reordered,
// truncated or substituted byte at these sizes.
func digestOf(body []byte) string {
	var sum uint64
	for _, b := range body {
		sum = bits.RotateLeft64(sum, 5) ^ uint64(b)
	}
	return fmt.Sprintf("%016x", sum)
}

func digestFor(size int) string { return digestOf(pattern(size)) }

// --- bench and parity --------------------------------------------------

func runBench(p *pairConfig, minSpeed, minCPU, minMem, minQuery float64) {
	if len(p.sizes) == 0 {
		log.Fatal("-sizes names no size")
	}
	engines, err := selected(p)
	if err != nil {
		log.Fatal(err)
	}
	ref, err := runPair(withPair(p, "ref", "ref"))
	if err != nil {
		log.Fatal(err)
	}
	if ref.MemKiB <= 0 {
		log.Fatal("no resident anonymous memory measurement for the reference")
	}
	emit(ref)
	for _, name := range engines {
		ours, err := runPair(withPair(p, name, name))
		if err != nil {
			log.Fatal(err)
		}
		if ref.Digest != ours.Digest {
			log.Fatalf("payload digest diverged: ref %s %s %s", ref.Digest, name, ours.Digest)
		}
		if ours.MemKiB <= 0 {
			log.Fatalf("no resident anonymous memory measurement for %s", name)
		}
		fmt.Printf("\n### %s\n", name)
		cpu := ratio(ref.CPUTime, ours.CPUTime)
		mem := ratio(float64(ref.MemKiB), float64(ours.MemKiB))
		rss := ratio(float64(ref.RSSKiB), float64(ours.RSSKiB))
		table := func(label string, ref, ours float64, ratio, floor float64) string {
			return fmt.Sprintf("| %s | %.2f | %.2f | %.2fx | %.2fx | %s |\n",
				label, ref, ours, ratio, floor, verdict(ratio, floor))
		}
		fmt.Println("| metric | reference | " + name + " | ratio | floor | verdict |")
		fmt.Println("| --- | --- | --- | --- | --- | --- |")
		cold := ratio(ref.ColdMS, ours.ColdMS)
		fmt.Print(table("cold start (ms)", ref.ColdMS, ours.ColdMS, cold, 1))
		for _, size := range ours.Sizes {
			var reference *sizeResult
			for i := range ref.Sizes {
				if ref.Sizes[i].Size == size.Size {
					reference = &ref.Sizes[i]
					break
				}
			}
			if reference == nil {
				log.Fatalf("the reference did not fetch %d bytes", size.Size)
			}
			speed := ratio(reference.WarmMS, size.WarmMS)
			fmt.Print(table(fmt.Sprintf("warm fetch %d B (ms)", size.Size), reference.WarmMS, size.WarmMS, speed, minSpeed))
			if speed < minSpeed {
				log.Fatalf("%s is slower than the reference at %d bytes: %.2fx, floor %.2fx", name, size.Size, speed, minSpeed)
			}
		}
		fmt.Print(table("CPU, client+server (ms)", ref.CPUTime, ours.CPUTime, cpu, minCPU))
		fmt.Print(table("memory, resident anonymous (KiB, client+server)", float64(ref.MemKiB), float64(ours.MemKiB), mem, minMem))
		fmt.Printf("| peak RSS, client+server (KiB) | %.2f | %.2f | %.2fx | - | info |\n", float64(ref.RSSKiB), float64(ours.RSSKiB), rss)
		queries := ratio(ref.KB, ours.KB)
		fmt.Print(table("queries per KiB", ref.KB, ours.KB, queries, minQuery))
		emit(ours)
		if cold < 1 {
			log.Fatalf("%s started slower than the reference: %.2fx", name, cold)
		}
		if cpu < minCPU {
			log.Fatalf("more CPU than the reference: %.2fx, floor %.2fx", cpu, minCPU)
		}
		if mem < minMem {
			log.Fatalf("more resident anonymous memory than the reference: %.2fx, floor %.2fx", mem, minMem)
		}
		if queries < minQuery {
			log.Fatalf("more queries per KiB than the reference: %.2fx, floor %.2fx", queries, minQuery)
		}
	}
}

func runParity(p *pairConfig) {
	if len(p.sizes) == 0 {
		log.Fatal("-sizes names no size")
	}
	engines, err := selected(p)
	if err != nil {
		log.Fatal(err)
	}
	pairs := [][2]string{{"ref", "ref"}}
	for _, name := range engines {
		pairs = append(pairs, [2]string{name, name}, [2]string{"ref", name}, [2]string{name, "ref"})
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
