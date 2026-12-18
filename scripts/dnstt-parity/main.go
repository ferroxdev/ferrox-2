// The DNSTT comparison for row 161.
//
// Every peer is a real process behind one scripted UDP resolver: the pinned
// bamsoftware DNSTT server and client plus the anonvector and getlantern
// implementations. `parity` pairs each available engine with itself and each
// supported server or client against the reference, so every pairing proves the
// wire is interoperable in both directions; `bench` reports the median of the
// first three flows after session readiness, warm fetches, CPU, resident
// anonymous memory and query economy for each contender.
//
// Run: go run . parity -ferrox ../../target/release/ferrox-app -ref-dir ../../target/dnstt-refs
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
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	zone = "t.example.com"
	// RFC 7748 X25519 test vector: the private key is the Noise static key and
	// the public key is what official DNSTT prints/accepts.
	seed      = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
	publicKey = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
	alive     = 45 * time.Second
)

var contenders = []string{"ferrox", "anonvector", "getlantern"}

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

func supports(engine, role string) bool {
	switch engine {
	case "ref", "ferrox", "anonvector":
		return true
	case "getlantern":
		if role == "client" {
			return true
		}
		return runtime.GOOS == "linux" && os.Geteuid() == 0
	}
	return false
}

func pairFor(name string) (string, string) {
	server, client := name, name
	if !supports(name, "server") {
		server = "ref"
	}
	if !supports(name, "client") {
		client = "ref"
	}
	return server, client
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
	log.SetPrefix("dnstt-parity: ")
	if len(os.Args) < 2 {
		log.Fatal("usage: dnstt-parity <origin|relay|pair|bench|parity> [flags]")
	}
	role := os.Args[1]
	fs := flag.NewFlagSet(role, flag.ExitOnError)
	switch role {
	case "origin":
		runOrigin(fs)
	case "relay":
		to := fs.String("to", "", "DNSTT server UDP address")
		stats := fs.String("stats", "", "write counters here every second and on SIGTERM")
		loss := fs.Int("loss", 0, "drop every Nth upstream query (0 = none)")
		verbose := fs.Bool("v", false, "log each query and answer")
		fs.Parse(os.Args[2:])
		runRelay(*to, *stats, *loss, *verbose)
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
		minSpeed := fs.Float64("min-speed", 1.0, "fail when the reference's warm median over ours falls below this")
		minCPU := fs.Float64("min-cpu-ratio", 1.0, "fail when the reference's CPU over ours falls below this")
		minMem := fs.Float64("min-mem-ratio", 1.0, "fail when the reference's resident anonymous memory over ours falls below this")
		minQuery := fs.Float64("min-query-ratio", 1.0, "fail when the reference's queries per KiB over ours falls below this")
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
	server  string
	client  string
	engines []string
	sizes   []int
	trials  int
	logDir  string
}

func pairFlags(fs *flag.FlagSet) func() *pairConfig {
	ferrox := fs.String("ferrox", "target/release/ferrox-app", "ferrox-app binary")
	refDir := fs.String("ref-dir", "upstream/dnstt", "directory holding built dnstt-server and dnstt-client")
	server := fs.String("server", "ref", "ref or a registered implementation")
	client := fs.String("client", "ref", "ref or a registered implementation")
	engines := fs.String("engines", "", "comma-separated contenders; empty means every registered one")
	sizes := fs.String("sizes", "4096,102400", "fetch sizes in bytes")
	trials := fs.Int("trials", 4, "fetches per size; the first timed flow follows a preflight")
	logDir := fs.String("log", "target/dnstt-parity", "child logs")
	return func() *pairConfig {
		p := &pairConfig{
			ferrox: *ferrox, refDir: *refDir, server: *server, client: *client,
			trials: *trials, logDir: *logDir,
		}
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
	MemKiB    int64        `json:"mem_kib"`
	RSSKiB    int64        `json:"rss_kib"`
}

func emit(r report) {
	line, _ := json.Marshal(r)
	fmt.Println(string(line))
}

type process struct {
	cmd  *exec.Cmd
	done chan error
	once sync.Once
	addr string
	key  string
	doh  string
}

func start(logDir, name, bin string, args ...string) (*process, error) {
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		return nil, err
	}
	return spawn(logDir, name, bin, args...)
}

func spawn(logDir, name, bin string, args ...string) (*process, error) {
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
				Doh  string `json:"doh"`
			}
			if json.Unmarshal(scanner.Bytes(), &hello) == nil {
				p.addr, p.key, p.doh = hello.Addr, hello.Key, hello.Doh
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

func spawnPT(logDir, name, bin string, args ...string) (*process, string, error) {
	cmd := exec.Command(bin, args...)
	stderr, err := os.Create(filepath.Join(logDir, name+".stderr.log"))
	if err != nil {
		return nil, "", err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, "", err
	}
	cmd.Stderr = stderr
	cmd.Env = append(os.Environ(),
		"TOR_PT_MANAGED_TRANSPORT_VER=1",
		"TOR_PT_CLIENT_TRANSPORTS=dnstt",
	)
	if err := cmd.Start(); err != nil {
		return nil, "", err
	}
	p := &process{cmd: cmd, done: make(chan error, 1)}
	go func() { p.done <- cmd.Wait() }()
	ready := make(chan string, 1)
	go func() {
		scanner := bufio.NewScanner(stdout)
		addr := ""
		sent := false
		for scanner.Scan() {
			fields := strings.Fields(scanner.Text())
			if len(fields) >= 4 && fields[0] == "CMETHOD" && fields[1] == "dnstt" {
				addr = dialableAddr(fields[3])
			}
			if !sent && len(fields) >= 2 && fields[0] == "CMETHODS" && fields[1] == "DONE" {
				sent = true
				ready <- addr
			}
		}
	}()
	select {
	case addr := <-ready:
		if addr == "" {
			p.stop()
			return nil, "", fmt.Errorf("%s reported no dnstt SOCKS address", name)
		}
		return p, addr, nil
	case err := <-p.done:
		return nil, "", fmt.Errorf("%s exited before it was ready: %w", name, err)
	case <-time.After(alive):
		p.stop()
		return nil, "", fmt.Errorf("%s never reported ready", name)
	}
}

func dialableAddr(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsUnspecified() {
		return addr
	}
	if ip.To4() != nil {
		return net.JoinHostPort("127.0.0.1", port)
	}
	return net.JoinHostPort("::1", port)
}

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

func (p *process) usage() (time.Duration, int64) { return childUsage(p.cmd) }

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

func referenceBinary(dir, name string) (string, error) {
	names := []string{filepath.Join(dir, name)}
	if runtime.GOOS == "windows" {
		names = append(names, filepath.Join(dir, name+".exe"))
	}
	for _, candidate := range names {
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return filepath.Abs(candidate)
		}
	}
	return "", fmt.Errorf("reference binary %s not found under %s", name, dir)
}

func binaryFor(dir, engine, role string) (string, error) {
	name := "dnstt-" + role
	if engine != "ref" {
		name = "dnstt-" + engine + "-" + role
	}
	return referenceBinary(dir, name)
}

func runPair(p *pairConfig) (report, error) {
	if !isEngine(p.server) {
		return report{}, fmt.Errorf("-server names unknown implementation %q", p.server)
	}
	if !isEngine(p.client) {
		return report{}, fmt.Errorf("-client names unknown implementation %q", p.client)
	}
	if !supports(p.server, "server") {
		return report{}, fmt.Errorf("%s server is not available on %s (uid %d)", p.server, runtime.GOOS, os.Geteuid())
	}
	if !supports(p.client, "client") {
		return report{}, fmt.Errorf("%s client is not available on %s", p.client, runtime.GOOS)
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
	dir, err := os.MkdirTemp("", "dnstt-parity-")
	if err != nil {
		return report{}, err
	}
	defer os.RemoveAll(dir)

	origin, err := start(p.logDir, "origin", self, "origin")
	if err != nil {
		return report{}, err
	}
	defer origin.stop()

	serverAddr, serverPeer, err := startServer(p, ferrox, dir, origin.addr)
	if err != nil {
		return report{}, err
	}
	defer serverPeer.stop()

	statsPath := filepath.Join(dir, "relay.json")
	relayArgs := []string{"relay", "-to", serverAddr, "-stats", statsPath}
	if os.Getenv("DNSTT_PARITY_RELAY_V") != "" {
		relayArgs = append(relayArgs, "-v")
	}
	relay, err := start(p.logDir, "relay", self, relayArgs...)
	if err != nil {
		return report{}, err
	}
	defer relay.stop()

	client, clientPeer, err := startClient(p, ferrox, dir, relay, origin.addr)
	if err != nil {
		return report{}, err
	}
	defer clientPeer.stop()

	preflight, err := fetch(client, origin.addr, p.server, p.sizes[0])
	if err != nil {
		return report{}, fmt.Errorf("%s: preflight fetch: %w", name, err)
	}
	if preflight.digest() != digestFor(p.sizes[0]) {
		return report{}, fmt.Errorf("%s: preflight payload mismatch", name)
	}

	const coldFetches = 3
	var cold fetched
	coldMSs := make([]float64, 0, coldFetches)
	for i := 0; i < coldFetches; i++ {
		started := time.Now()
		got, err := fetch(client, origin.addr, p.server, p.sizes[0])
		elapsed := float64(time.Since(started).Microseconds()) / 1000
		if err != nil {
			return report{}, fmt.Errorf("%s: cold fetch: %w", name, err)
		}
		if i == 0 {
			cold = got
		} else if got.digest() != cold.digest() {
			return report{}, fmt.Errorf("%s: cold payload mismatch", name)
		}
		coldMSs = append(coldMSs, elapsed)
	}
	sort.Float64s(coldMSs)
	coldMS := coldMSs[len(coldMSs)/2]
	digest := cold.digest()
	warm := make(map[int][]float64, len(p.sizes))
	total := cold.size
	trials := max(p.trials-1, 1)
	for _, size := range p.sizes {
		for trial := 0; trial < trials; trial++ {
			got, err := fetch(client, origin.addr, p.server, size)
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
		results = append(results, sizeResult{
			Size: size, WarmMS: median,
			Speed: (float64(size) / (1 << 20)) / (median / 1000),
		})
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

type access struct {
	addr  string
	socks bool
	auth  string
}

func startServer(p *pairConfig, ferrox, dir, origin string) (string, *process, error) {
	var addr string
	var port int
	if p.server == "getlantern" {
		addr = "127.0.0.1:53"
	} else {
		var err error
		port, err = freeUDPPort()
		if err != nil {
			return "", nil, err
		}
		addr = fmt.Sprintf("127.0.0.1:%d", port)
	}
	if p.server == "ferrox" {
		config := map[string]any{
			"inbounds": []any{map[string]any{
				"listen": "127.0.0.1", "port": port, "protocol": "dnstt",
				"settings": map[string]any{
					"domain": zone, "privateKey": seed, "upstream": origin,
				},
			}},
			"outbounds": []any{map[string]any{"protocol": "freedom"}},
		}
		path := filepath.Join(dir, "server.json")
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
			return "", nil, fmt.Errorf("ferrox server exited: %w", err)
		}
		return addr, peer, nil
	}
	bin, err := binaryFor(p.refDir, p.server, "server")
	if err != nil {
		return "", nil, err
	}
	args := []string{"-udp", addr, "-privkey", seed, zone}
	if p.server != "getlantern" {
		args = append(args, origin)
	}
	peer, err := spawnQuiet(p.logDir, "server", bin, args...)
	if err != nil {
		return "", nil, err
	}
	time.Sleep(300 * time.Millisecond)
	if err := peer.alive(); err != nil {
		return "", nil, fmt.Errorf("%s server exited: %w", p.server, err)
	}
	return addr, peer, nil
}

func startClient(p *pairConfig, ferrox, dir string, relay *process, origin string) (access, *process, error) {
	port, err := freeTCPPort()
	if err != nil {
		return access{}, nil, err
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	switch p.client {
	case "ref", "anonvector", "getlantern":
		bin, err := binaryFor(p.refDir, p.client, "client")
		if err != nil {
			return access{}, nil, err
		}
		if p.client == "ref" {
			peer, err := spawnQuiet(p.logDir, "client", bin,
				"-udp", relay.addr, "-pubkey", publicKey, zone, addr)
			if err != nil {
				return access{}, nil, err
			}
			if err := waitTCP(addr, 15*time.Second); err != nil {
				peer.stop()
				return access{}, nil, err
			}
			if err := peer.alive(); err != nil {
				return access{}, nil, fmt.Errorf("reference client exited: %w", err)
			}
			return access{addr: addr}, peer, nil
		}
		if p.client == "anonvector" {
			peer, ptAddr, err := spawnPT(p.logDir, "client", bin)
			if err != nil {
				return access{}, nil, err
			}
			if err := waitTCP(ptAddr, 15*time.Second); err != nil {
				peer.stop()
				return access{}, nil, err
			}
			if err := peer.alive(); err != nil {
				return access{}, nil, fmt.Errorf("anonvector client exited: %w", err)
			}
			args := fmt.Sprintf("udp=%s;pubkey=%s;domain=%s", relay.addr, publicKey, zone)
			return access{addr: ptAddr, socks: true, auth: args}, peer, nil
		}
		peer, err := spawn(p.logDir, "client", bin,
			"-listen", addr, "-doh", relay.doh, "-domain", zone,
			"-pubkey", publicKey, "-origin", origin)
		if err != nil {
			return access{}, nil, err
		}
		if err := waitTCP(addr, 15*time.Second); err != nil {
			peer.stop()
			return access{}, nil, err
		}
		if err := peer.alive(); err != nil {
			return access{}, nil, fmt.Errorf("getlantern client exited: %w", err)
		}
		return access{addr: addr}, peer, nil
	}
	host, portText, err := net.SplitHostPort(relay.addr)
	if err != nil {
		return access{}, nil, err
	}
	relayPort, _ := strconv.Atoi(portText)
	config := map[string]any{
		"inbounds": []any{map[string]any{
			"listen": "127.0.0.1", "port": port, "protocol": "mixed",
		}},
		"outbounds": []any{map[string]any{
			"protocol": "dnstt",
			"settings": map[string]any{
				"domain": zone, "publicKey": publicKey,
				"address": host, "port": relayPort,
				"resolvers": []any{relay.addr},
			},
		}},
	}
	path := filepath.Join(dir, "client.json")
	if err := writeJSON(path, config); err != nil {
		return access{}, nil, err
	}
	if out, err := exec.Command(ferrox, "-test", "-c", path).CombinedOutput(); err != nil {
		return access{}, nil, fmt.Errorf("ferrox client config refused: %v: %s", err, out)
	}
	peer, err := spawnQuiet(p.logDir, "client", ferrox, "run", "-c", path)
	if err != nil {
		return access{}, nil, err
	}
	if err := waitTCP(addr, 15*time.Second); err != nil {
		peer.stop()
		return access{}, nil, err
	}
	return access{addr: addr, socks: true}, peer, nil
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

func serveOrigin(conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	line, err := reader.ReadString('\n')
	if err != nil {
		return
	}
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, "GET ") || strings.HasPrefix(trimmed, "HEAD ") {
		fields := strings.Fields(trimmed)
		if len(fields) < 2 {
			return
		}
		for {
			header, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			if strings.TrimSpace(header) == "" {
				break
			}
		}
		u, err := url.Parse(fields[1])
		if err != nil {
			return
		}
		n, err := strconv.Atoi(u.Query().Get("size"))
		if err != nil || n < 0 || n > 1<<24 {
			return
		}
		body := pattern(n)
		head := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(body))
		if _, err := conn.Write([]byte(head)); err != nil {
			return
		}
		if fields[0] != "HEAD" {
			_, _ = conn.Write(body)
		}
		return
	}
	n, err := strconv.Atoi(trimmed)
	if err != nil || n < 0 || n > 1<<24 {
		return
	}
	_, _ = conn.Write(pattern(n))
}

func runRelay(to, statsPath string, loss int, verbose bool) {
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
	dohBack, err := net.DialUDP("udp", nil, target)
	if err != nil {
		log.Fatal(err)
	}
	dohListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	r := &relay{
		front:      front,
		back:       back,
		pending:    map[uint16]hop{},
		verbose:    verbose,
		doh:        dohBack,
		dohPending: map[uint16]chan []byte{},
	}
	go r.reply()
	go r.dohReply()
	dohURL := "http://" + dohListener.Addr().String() + "/dns-query"
	go func() {
		_ = http.Serve(dohListener, http.HandlerFunc(r.serveDoH))
	}()
	fmt.Printf("{\"addr\":%q,\"doh\":%q}\n", front.LocalAddr().String(), dohURL)
	if statsPath != "" {
		go func() {
			for range time.Tick(time.Second) {
				raw, _ := json.Marshal(r.snapshot())
				_ = os.WriteFile(statsPath, raw, 0o600)
			}
		}()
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
	queries, answers, upBytes, downBytes atomic.Int64
	doh                                  *net.UDPConn
	dohMu                                sync.Mutex
	dohPending                           map[uint16]chan []byte
	dohNext                              uint16
}

func (r *relay) dohReply() {
	buf := make([]byte, 4096)
	for {
		n, err := r.doh.Read(buf)
		if err != nil {
			return
		}
		if n < 12 {
			continue
		}
		id := binary.BigEndian.Uint16(buf)
		r.dohMu.Lock()
		ch, ok := r.dohPending[id]
		delete(r.dohPending, id)
		r.dohMu.Unlock()
		if ok {
			msg := append([]byte(nil), buf[:n]...)
			ch <- msg
		}
	}
}

func (r *relay) dohExchange(query []byte) ([]byte, error) {
	r.dohMu.Lock()
	for range 65536 {
		r.dohNext++
		if _, used := r.dohPending[r.dohNext]; !used {
			break
		}
	}
	id := r.dohNext
	ch := make(chan []byte, 1)
	r.dohPending[id] = ch
	r.dohMu.Unlock()
	msg := append([]byte(nil), query...)
	original := binary.BigEndian.Uint16(query)
	binary.BigEndian.PutUint16(msg, id)
	r.queries.Add(1)
	r.upBytes.Add(int64(len(query)))
	if _, err := r.doh.Write(msg); err != nil {
		r.dohMu.Lock()
		delete(r.dohPending, id)
		r.dohMu.Unlock()
		return nil, err
	}
	select {
	case reply := <-ch:
		r.answers.Add(1)
		r.downBytes.Add(int64(len(reply)))
		out := append([]byte(nil), reply...)
		binary.BigEndian.PutUint16(out, original)
		return out, nil
	case <-time.After(5 * time.Second):
		r.dohMu.Lock()
		delete(r.dohPending, id)
		r.dohMu.Unlock()
		return nil, errors.New("DoH DNS exchange timed out")
	}
}

func (r *relay) serveDoH(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	query, err := io.ReadAll(io.LimitReader(req.Body, 65535))
	if err != nil || len(query) < 12 {
		http.Error(w, "bad DNS message", http.StatusBadRequest)
		return
	}
	reply, err := r.dohExchange(query)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(reply)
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

// --- fetch -------------------------------------------------------------

type fetched struct {
	size int
	ms   float64
	sum  []byte
}

func (f fetched) digest() string { return digestOf(f.sum) }

func fetch(proxy access, originAddr, server string, size int) (fetched, error) {
	deadline := time.Now().Add(alive)
	var last error
	for time.Now().Before(deadline) {
		got, err := fetchOnce(proxy, originAddr, server, size)
		if err == nil {
			return got, nil
		}
		last = err
		time.Sleep(100 * time.Millisecond)
	}
	return fetched{}, last
}

func fetchOnce(proxy access, originAddr, server string, size int) (fetched, error) {
	conn, err := net.DialTimeout("tcp", proxy.addr, 5*time.Second)
	if err != nil {
		return fetched{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(alive))
	if proxy.socks {
		if err := socksConnect(conn, originAddr, proxy.auth); err != nil {
			return fetched{}, err
		}
	}
	started := time.Now()
	var body []byte
	if server == "getlantern" {
		req, err := http.NewRequest("GET", "http://"+originAddr+"/pattern?size="+strconv.Itoa(size), nil)
		if err != nil {
			return fetched{}, err
		}
		if _, err := fmt.Fprintf(conn,
			"GET /pattern?size=%d HTTP/1.1\r\nHost: %s\r\nAccept: application/octet-stream\r\nConnection: close\r\n\r\n",
			size, originAddr); err != nil {
			return fetched{}, err
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), req)
		if err != nil {
			return fetched{}, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fetched{}, fmt.Errorf("origin HTTP %d", resp.StatusCode)
		}
		body, err = io.ReadAll(io.LimitReader(resp.Body, int64(size)+1))
		if err != nil {
			return fetched{}, err
		}
		if len(body) != size {
			return fetched{}, fmt.Errorf("origin returned %d bytes for %d", len(body), size)
		}
	} else {
		if _, err := fmt.Fprintf(conn, "%d\n", size); err != nil {
			return fetched{}, err
		}
		body = make([]byte, size)
		if _, err := io.ReadFull(conn, body); err != nil {
			return fetched{}, err
		}
	}
	ms := float64(time.Since(started).Microseconds()) / 1000
	if digestOf(body) != digestOf(pattern(size)) {
		return fetched{}, fmt.Errorf("payload mismatch at %d bytes", size)
	}
	return fetched{size: size, ms: ms, sum: body}, nil
}

func socksConnect(conn net.Conn, target, auth string) error {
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
	reply := make([]byte, 2)
	if auth != "" {
		if len(auth) > 255 {
			return fmt.Errorf("SOCKS auth arguments are %d bytes", len(auth))
		}
		if _, err := conn.Write([]byte{5, 1, 2}); err != nil {
			return err
		}
		if _, err := io.ReadFull(conn, reply); err != nil {
			return err
		}
		if reply[0] != 5 || reply[1] != 2 {
			return fmt.Errorf("socks auth greeting: %v", reply)
		}
		request := append([]byte{1, byte(len(auth))}, []byte(auth)...)
		request = append(request, 1, 0)
		if _, err := conn.Write(request); err != nil {
			return err
		}
		if _, err := io.ReadFull(conn, reply); err != nil {
			return err
		}
		if reply[0] != 1 || reply[1] != 0 {
			return fmt.Errorf("socks auth: %v", reply)
		}
	} else {
		if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
			return err
		}
		if _, err := io.ReadFull(conn, reply); err != nil {
			return err
		}
		if reply[0] != 5 || reply[1] != 0 {
			return fmt.Errorf("socks greeting: %v", reply)
		}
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
	reports := make(map[string]report, len(engines))
	for _, name := range engines {
		server, client := pairFor(name)
		ours, err := runPair(withPair(p, server, client))
		if err != nil {
			log.Fatal(err)
		}
		if ref.Digest != ours.Digest {
			log.Fatalf("payload digest diverged: ref %s %s %s", ref.Digest, name, ours.Digest)
		}
		if ours.MemKiB <= 0 {
			log.Fatalf("no resident anonymous memory measurement for %s", name)
		}
		reports[name] = ours
		gated := name == "ferrox"
		floorLabel := func(floor float64) string {
			if !gated {
				return "-"
			}
			return fmt.Sprintf("%.2fx", floor)
		}
		tableVerdict := func(value, floor float64) string {
			if !gated {
				return "info"
			}
			return verdict(value, floor)
		}
		fmt.Printf("\n### %s (%s-server/%s-client)\n", name, server, client)
		cpu := ratio(ref.CPUTime, ours.CPUTime)
		mem := ratio(float64(ref.MemKiB), float64(ours.MemKiB))
		rss := ratio(float64(ref.RSSKiB), float64(ours.RSSKiB))
		table := func(label string, ref, ours float64, ratio, floor float64) string {
			return fmt.Sprintf("| %s | %.2f | %.2f | %.2fx | %s | %s |\n",
				label, ref, ours, ratio, floorLabel(floor), tableVerdict(ratio, floor))
		}
		fmt.Println("| metric | reference | " + name + " | ratio | floor | verdict |")
		fmt.Println("| --- | --- | --- | --- | --- | --- |")
		cold := ratio(ref.ColdMS, ours.ColdMS)
		fmt.Print(table("cold flow (ms)", ref.ColdMS, ours.ColdMS, cold, 1))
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
			if gated && speed < minSpeed {
				log.Fatalf("%s is slower than the reference at %d bytes: %.2fx, floor %.2fx", name, size.Size, speed, minSpeed)
			}
		}
		fmt.Print(table("CPU, client+server (ms)", ref.CPUTime, ours.CPUTime, cpu, minCPU))
		fmt.Print(table("memory, resident anonymous (KiB, client+server)", float64(ref.MemKiB), float64(ours.MemKiB), mem, minMem))
		fmt.Printf("| peak RSS, client+server (KiB) | %.2f | %.2f | %.2fx | - | info |\n", float64(ref.RSSKiB), float64(ours.RSSKiB), rss)
		queries := ratio(ref.KB, ours.KB)
		fmt.Print(table("queries per KiB", ref.KB, ours.KB, queries, minQuery))
		emit(ours)
		if gated && cold < 1 {
			log.Fatalf("%s first flow was slower than the reference: %.2fx", name, cold)
		}
		if gated && cpu < minCPU {
			log.Fatalf("more CPU than the reference: %.2fx, floor %.2fx", cpu, minCPU)
		}
		if gated && mem < minMem {
			log.Fatalf("more resident anonymous memory than the reference: %.2fx, floor %.2fx", mem, minMem)
		}
		if gated && queries < minQuery {
			log.Fatalf("more queries per KiB than the reference: %.2fx, floor %.2fx", queries, minQuery)
		}
	}
	ferrox, ok := reports["ferrox"]
	if !ok {
		return
	}
	for _, name := range engines {
		if name == "ferrox" {
			continue
		}
		other := reports[name]
		failed := false
		fmt.Printf("\n### ferrox versus %s\n", name)
		fmt.Println("| metric | " + name + " | ferrox | ferrox ratio | verdict |")
		fmt.Println("| --- | --- | --- | --- | --- |")
		gate := func(label string, otherValue, ferroxValue float64) {
			r := ratio(otherValue, ferroxValue)
			verdict := "pass"
			if r < 1 {
				verdict = "FAIL"
				failed = true
			}
			fmt.Printf("| %s | %.2f | %.2f | %.2fx | %s |\n",
				label, otherValue, ferroxValue, r, verdict)
		}
		gate("cold flow (ms)", other.ColdMS, ferrox.ColdMS)
		for _, size := range ferrox.Sizes {
			var match *sizeResult
			for i := range other.Sizes {
				if other.Sizes[i].Size == size.Size {
					match = &other.Sizes[i]
					break
				}
			}
			if match != nil {
				gate(fmt.Sprintf("warm fetch %d B (ms)", size.Size), match.WarmMS, size.WarmMS)
			}
		}
		gate("CPU, client+server (ms)", other.CPUTime, ferrox.CPUTime)
		gate("memory, resident anonymous (KiB, client+server)", float64(other.MemKiB), float64(ferrox.MemKiB))
		gate("queries per KiB", other.KB, ferrox.KB)
		if failed {
			log.Fatalf("ferrox is slower or heavier than %s", name)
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
		if supports(name, "server") && supports(name, "client") {
			pairs = append(pairs, [2]string{name, name})
		}
		if supports(name, "client") {
			pairs = append(pairs, [2]string{"ref", name})
		}
		if supports(name, "server") {
			pairs = append(pairs, [2]string{name, "ref"})
		}
	}
	want := digestFor(p.sizes[0])
	bad := 0
	fmt.Println("| pairing | cold flow (ms) | warm fetch (ms) | queries | digest | verdict |")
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
