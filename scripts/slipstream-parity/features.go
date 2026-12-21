package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const probeAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789-_!#$%&()*+,/:;<=>?@[]^{|}~`"

type featureSuite struct {
	ferrox  string
	refDir  string
	cert    string
	key     string
	logDir  string
	engines []string
	workDir string
	passed  int
}

func runFeatures(args []string) {
	fs := flag.NewFlagSet("features", flag.ExitOnError)
	ferrox := fs.String("ferrox", "target/release/ferrox-app", "ferrox-app binary")
	refDir := fs.String("ref-dir", "target/slipstream-ref", "official SlipStream binaries and certificates")
	cert := fs.String("cert", "", "server certificate PEM path (default <ref-dir>/cert.pem)")
	key := fs.String("key", "", "server private key PEM path (default <ref-dir>/key.pem)")
	logDir := fs.String("log", "target/slipstream-parity", "child logs")
	engines := fs.String("engines", "ferrox,turbo", "comma-separated server engines to probe")
	fs.Parse(args)
	ferroxPath, err := filepath.Abs(*ferrox)
	if err != nil {
		log.Fatal(err)
	}
	refPath, err := filepath.Abs(*refDir)
	if err != nil {
		log.Fatal(err)
	}
	certPath := *cert
	if certPath == "" {
		certPath = filepath.Join(refPath, "cert.pem")
	}
	keyPath := *key
	if keyPath == "" {
		keyPath = filepath.Join(refPath, "key.pem")
	}
	certPath, err = filepath.Abs(certPath)
	if err != nil {
		log.Fatal(err)
	}
	keyPath, err = filepath.Abs(keyPath)
	if err != nil {
		log.Fatal(err)
	}
	workDir, err := os.MkdirTemp("", "slipstream-features-")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(workDir)
	suite := &featureSuite{
		ferrox: ferroxPath, refDir: refPath, cert: certPath, key: keyPath,
		logDir: *logDir, workDir: workDir,
	}
	for _, name := range strings.Split(*engines, ",") {
		name = strings.TrimSpace(name)
		if name != "" && name != "ref" && name != "rust" {
			suite.engines = append(suite.engines, name)
		}
	}
	if err := suite.run(); err != nil {
		log.Fatal(err)
	}
	log.Printf("features: %d checks passed", suite.passed)
}

func (s *featureSuite) pass(name string) {
	s.passed++
	log.Printf("PASS %s", name)
}

type featureServer struct {
	addr  string
	stop  func()
	addrU string
}

func (s *featureSuite) startServer(name, engine string, domains []string, extra map[string]any) (*featureServer, error) {
	origin, closeOrigin, err := startOrigin()
	if err != nil {
		return nil, err
	}
	logDir := filepath.Join(s.logDir, name)
	if engine != "ferrox" {
		p := &pairConfig{
			ferrox: s.ferrox, refDir: s.refDir, cert: s.cert, key: s.key,
			server: engine, logDir: logDir,
		}
		addr, peer, err := startServer(p, s.ferrox, s.refDir, s.cert, s.key, origin, filepath.Join(s.workDir, name))
		if err != nil {
			closeOrigin()
			return nil, err
		}
		return &featureServer{addr: addr, addrU: addr, stop: func() {
			peer.stop()
			closeOrigin()
		}}, nil
	}
	port, err := freeUDPPort()
	if err != nil {
		closeOrigin()
		return nil, err
	}
	settings := map[string]any{
		"targetAddress": origin, "cert": s.cert, "key": s.key,
	}
	if len(domains) == 0 {
		settings["domain"] = zone
	} else {
		settings["domains"] = domains
	}
	for key, value := range extra {
		settings[key] = value
	}
	config := map[string]any{
		"inbounds": []any{map[string]any{
			"listen": "127.0.0.1", "port": port, "protocol": "slipstream", "settings": settings,
		}},
		"outbounds": []any{map[string]any{"protocol": "freedom"}},
	}
	dir := filepath.Join(s.workDir, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		closeOrigin()
		return nil, err
	}
	path := filepath.Join(dir, "server.json")
	if err := writeJSON(path, config); err != nil {
		closeOrigin()
		return nil, err
	}
	if out, err := exec.Command(s.ferrox, "-test", "-c", path).CombinedOutput(); err != nil {
		closeOrigin()
		return nil, fmt.Errorf("ferrox server config refused: %v: %s", err, out)
	}
	peer, err := spawnQuiet(logDir, "server", s.ferrox, "run", "-c", path)
	if err != nil {
		closeOrigin()
		return nil, err
	}
	time.Sleep(300 * time.Millisecond)
	if err := peer.alive(); err != nil {
		peer.stop()
		closeOrigin()
		return nil, fmt.Errorf("ferrox server exited: %w", err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	return &featureServer{addr: addr, addrU: addr, stop: func() {
		peer.stop()
		closeOrigin()
	}}, nil
}

func domainLabels(domain string) [][]byte {
	parts := strings.Split(strings.TrimSuffix(domain, "."), ".")
	labels := make([][]byte, 0, len(parts))
	for _, part := range parts {
		labels = append(labels, []byte(part))
	}
	return labels
}

func buildDNSQuery(txn uint16, sub [][]byte, domain string, edns bool) []byte {
	var out []byte
	var header [12]byte
	binary.BigEndian.PutUint16(header[0:2], txn)
	binary.BigEndian.PutUint16(header[2:4], 0x0100)
	binary.BigEndian.PutUint16(header[4:6], 1)
	if edns {
		binary.BigEndian.PutUint16(header[10:12], 1)
	}
	out = append(out, header[:]...)
	for _, label := range append(sub, domainLabels(domain)...) {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0)
	out = append(out, 0, 16, 0, 1)
	if edns {
		out = append(out, 0, 0, 41, 0x10, 0x00, 0, 0, 0, 0, 0, 0)
	}
	return out
}

type dnsAnswer struct {
	payload []byte
	tc      bool
	rcode   int
}

func skipName(msg []byte, at int) (int, error) {
	for {
		if at >= len(msg) {
			return 0, fmt.Errorf("truncated name")
		}
		length := int(msg[at])
		if length == 0 {
			return at + 1, nil
		}
		if length&0xc0 == 0xc0 {
			if at+2 > len(msg) {
				return 0, fmt.Errorf("truncated pointer")
			}
			return at + 2, nil
		}
		at += 1 + length
		if at > len(msg) {
			return 0, fmt.Errorf("truncated label")
		}
	}
}

func parseDNSAnswer(msg []byte, txn uint16) (dnsAnswer, error) {
	if len(msg) < 12 {
		return dnsAnswer{}, fmt.Errorf("short DNS response")
	}
	if binary.BigEndian.Uint16(msg[0:2]) != txn {
		return dnsAnswer{}, fmt.Errorf("transaction mismatch")
	}
	answer := dnsAnswer{tc: msg[2]&0x02 != 0, rcode: int(msg[3] & 0x0f)}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	at := 12
	var err error
	for range qd {
		if at, err = skipName(msg, at); err != nil {
			return dnsAnswer{}, err
		}
		at += 4
	}
	for range an {
		if at, err = skipName(msg, at); err != nil {
			return dnsAnswer{}, err
		}
		if at+10 > len(msg) {
			return dnsAnswer{}, fmt.Errorf("short answer")
		}
		rtype := binary.BigEndian.Uint16(msg[at : at+2])
		rdlen := int(binary.BigEndian.Uint16(msg[at+8 : at+10]))
		at += 10
		if at+rdlen > len(msg) {
			return dnsAnswer{}, fmt.Errorf("short rdata")
		}
		if rtype == 16 {
			pos, end := at, at+rdlen
			for pos < end {
				length := int(msg[pos])
				pos++
				if pos+length > end {
					return dnsAnswer{}, fmt.Errorf("short TXT")
				}
				answer.payload = append(answer.payload, msg[pos:pos+length]...)
				pos += length
			}
		}
		at += rdlen
	}
	return answer, nil
}

func udpQuery(addr string, query []byte, txn uint16) (dnsAnswer, error) {
	conn, err := net.DialTimeout("udp", addr, 2*time.Second)
	if err != nil {
		return dnsAnswer{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(query); err != nil {
		return dnsAnswer{}, err
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		return dnsAnswer{}, err
	}
	return parseDNSAnswer(buf[:n], txn)
}

func tcpQuery(addr string, query []byte, txn uint16) (dnsAnswer, error) {
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		return dnsAnswer{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(query)))
	copy(frame[2:], query)
	if _, err := conn.Write(frame); err != nil {
		return dnsAnswer{}, err
	}
	if _, err := io.ReadFull(conn, frame[:2]); err != nil {
		return dnsAnswer{}, err
	}
	n := int(binary.BigEndian.Uint16(frame[:2]))
	body := make([]byte, n)
	if _, err := io.ReadFull(conn, body); err != nil {
		return dnsAnswer{}, err
	}
	return parseDNSAnswer(body, txn)
}

func (s *featureSuite) testProbes(engine string) error {
	name := "probes-" + engine
	server, err := s.startServer(name, engine, nil, nil)
	if err != nil {
		return err
	}
	defer server.stop()
	udpChecks := []struct {
		labels [][]byte
		prefix string
		size   int
	}{
		{[][]byte{[]byte("9probe")}, "SLIPOK9:", 900},
		{[][]byte{[]byte("9big3850")}, "SLIPBIG:", 3850},
		{[][]byte{[]byte("9r8"), []byte("ab"), []byte("cd"), []byte("nonce")}, "SLIP8OK:abcd", 0},
	}
	c64 := append([]byte("9c64"), []byte(probeAlphabet)...)
	c64 = append(c64, []byte("r1")...)
	udpChecks = append(udpChecks, struct {
		labels [][]byte
		prefix string
		size   int
	}{[][]byte{c64[:55], c64[55:]}, "SLIP64OK", 0})
	for index, check := range udpChecks {
		txn := uint16(0x1000 + index)
		query := buildDNSQuery(txn, check.labels, zone, true)
		answer, err := udpQuery(server.addr, query, txn)
		if err != nil {
			return fmt.Errorf("%s UDP probe %d: %w", engine, index, err)
		}
		if answer.tc || !strings.HasPrefix(string(answer.payload), check.prefix) {
			return fmt.Errorf("%s UDP probe %d: tc=%v payload=%q", engine, index, answer.tc, preview(answer.payload))
		}
		if check.size > 0 && len(answer.payload) != check.size {
			return fmt.Errorf("%s UDP probe %d: len=%d want %d", engine, index, len(answer.payload), check.size)
		}
	}
	txn := uint16(0x2000)
	query := buildDNSQuery(txn, [][]byte{[]byte("9tcp24000")}, zone, true)
	answer, err := udpQuery(server.addr, query, txn)
	if err != nil {
		return fmt.Errorf("%s UDP 9tcp probe: %w", engine, err)
	}
	if !answer.tc {
		return fmt.Errorf("%s UDP 9tcp probe: TC flag not set", engine)
	}
	answer, err = tcpQuery(server.addr, buildDNSQuery(txn, [][]byte{[]byte("9tcp24000")}, zone, true), txn)
	if err != nil {
		return fmt.Errorf("%s TCP 9tcp probe: %w", engine, err)
	}
	if answer.tc || len(answer.payload) != 24000 || !strings.HasPrefix(string(answer.payload), "SLIPTCP:") {
		return fmt.Errorf("%s TCP 9tcp probe: tc=%v len=%d prefix=%q", engine, answer.tc, len(answer.payload), preview(answer.payload))
	}
	s.pass("wire probes and UDP-to-TCP truncation on " + engine)
	return nil
}

func preview(payload []byte) string {
	if len(payload) > 32 {
		return string(payload[:32])
	}
	return string(payload)
}

func (s *featureSuite) testFerroxDomainsAndFallback() error {
	server, err := s.startServer(
		"ferrox-domains", "ferrox",
		[]string{"a.example.com", "b.example.com"},
		map[string]any{"maxConnections": 8, "idleTimeoutSeconds": 5},
	)
	if err != nil {
		return err
	}
	defer server.stop()
	txn := uint16(0x3000)
	query := buildDNSQuery(txn, [][]byte{[]byte("9probe")}, "b.example.com", true)
	answer, err := udpQuery(server.addr, query, txn)
	if err != nil {
		return fmt.Errorf("multi-domain probe: %w", err)
	}
	if !strings.HasPrefix(string(answer.payload), "SLIPOK9:") {
		return fmt.Errorf("multi-domain probe payload=%q", preview(answer.payload))
	}
	s.pass("multiple inbound zones")

	echoConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer echoConn.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, peer, err := echoConn.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = echoConn.WriteTo(buf[:n], peer)
		}
	}()
	fallbackServer, err := s.startServer(
		"ferrox-fallback", "ferrox", nil,
		map[string]any{"fallback": echoConn.LocalAddr().String()},
	)
	if err != nil {
		return err
	}
	defer fallbackServer.stop()
	conn, err := net.DialTimeout("udp", fallbackServer.addr, 2*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	payload := []byte("not-a-dns-packet")
	if _, err := conn.Write(payload); err != nil {
		return err
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return fmt.Errorf("UDP fallback echo: %w", err)
	}
	if string(buf[:n]) != string(payload) {
		return fmt.Errorf("UDP fallback echo got %q", buf[:n])
	}
	s.pass("UDP fallback forwarding")
	return nil
}

func (s *featureSuite) runFeatureClient(name, resolver string, extra map[string]any) error {
	originAddr, closeOrigin, err := startOrigin()
	if err != nil {
		return err
	}
	defer closeOrigin()
	originHost, originPortText, err := net.SplitHostPort(originAddr)
	if err != nil {
		return err
	}
	originPort, err := strconv.Atoi(originPortText)
	if err != nil {
		return err
	}
	port, err := freeTCPPort()
	if err != nil {
		return err
	}
	clientAddr := fmt.Sprintf("127.0.0.1:%d", port)
	settings := map[string]any{
		"domain": zone, "resolvers": []any{resolver},
	}
	for key, value := range extra {
		settings[key] = value
	}
	config := map[string]any{
		"inbounds": []any{map[string]any{
			"listen": "127.0.0.1", "port": port, "protocol": "dokodemo-door",
			"settings": map[string]any{
				"network": "tcp", "address": originHost, "port": originPort,
			},
		}},
		"outbounds": []any{map[string]any{"protocol": "slipstream", "settings": settings}},
	}
	dir := filepath.Join(s.workDir, "client-"+name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	path := filepath.Join(dir, "client.json")
	if err := writeJSON(path, config); err != nil {
		return err
	}
	if out, err := exec.Command(s.ferrox, "-test", "-c", path).CombinedOutput(); err != nil {
		return fmt.Errorf("ferrox client config refused: %v: %s", err, out)
	}
	client, err := spawnQuiet(filepath.Join(s.logDir, "client-"+name), "client", s.ferrox, "run", "-c", path)
	if err != nil {
		return err
	}
	defer client.stop()
	if err := waitTCP(clientAddr, 15*time.Second); err != nil {
		return err
	}
	got, err := fetch(clientAddr, 4096)
	if err != nil {
		return fmt.Errorf("%s fetch: %w", name, err)
	}
	if got.digest() != digestFor(4096) {
		return fmt.Errorf("%s payload digest mismatch", name)
	}
	return nil
}

func (s *featureSuite) testClientMode(name, serverEngine string, extra map[string]any) error {
	server, err := s.startServer("mode-server-"+name, serverEngine, nil, nil)
	if err != nil {
		return err
	}
	defer server.stop()
	relay, err := startRelay(server.addr)
	if err != nil {
		return err
	}
	defer relay.stop()
	return s.runFeatureClient(name, relay.addr(), extra)
}

func (s *featureSuite) testTLS(name string, doh bool) error {
	dir := filepath.Join(s.workDir, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	cert, caPath, certPath, keyPath, err := generateFeatureCertificate(dir)
	if err != nil {
		return err
	}
	server, err := s.startServer("tls-server-"+name, "ferrox", nil, map[string]any{
		"cert": certPath, "key": keyPath,
	})
	if err != nil {
		return err
	}
	defer server.stop()
	relay, err := startRelay(server.addr)
	if err != nil {
		return err
	}
	defer relay.stop()
	url, stop, err := startDNSOverTLS(relay.addr(), doh, cert)
	if err != nil {
		return err
	}
	defer stop()
	if err := s.runFeatureClient(name, url, map[string]any{"caCert": caPath}); err != nil {
		return err
	}
	s.pass(name + " resolver transport")
	return nil
}

func startDNSOverTLS(relayAddr string, doh bool, cert tls.Certificate) (string, func(), error) {
	if doh {
		config := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
		listener, err := tls.Listen("tcp", "127.0.0.1:0", config)
		if err != nil {
			return "", nil, err
		}
		server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(io.LimitReader(r.Body, 65536))
			if err != nil {
				http.Error(w, "read", http.StatusBadRequest)
				return
			}
			reply, err := forwardDNS(relayAddr, body)
			if err != nil {
				http.Error(w, "relay", http.StatusBadGateway)
				return
			}
			w.Header().Set("Content-Type", "application/dns-message")
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(reply)))
			_, _ = w.Write(reply)
		})}
		go func() { _ = server.Serve(listener) }()
		return "https://" + listener.Addr().String() + "/dns-query", func() {
			_ = server.Close()
			_ = listener.Close()
		}, nil
	}
	config := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	listener, err := tls.Listen("tcp", "127.0.0.1:0", config)
	if err != nil {
		return "", nil, err
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
				for {
					var prefix [2]byte
					if _, err := io.ReadFull(conn, prefix[:]); err != nil {
						return
					}
					query := make([]byte, int(binary.BigEndian.Uint16(prefix[:])))
					if _, err := io.ReadFull(conn, query); err != nil {
						return
					}
					reply, err := forwardDNS(relayAddr, query)
					if err != nil {
						return
					}
					frame := make([]byte, 2+len(reply))
					binary.BigEndian.PutUint16(frame[0:2], uint16(len(reply)))
					copy(frame[2:], reply)
					if _, err := conn.Write(frame); err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	return "dot://" + listener.Addr().String(), func() { _ = listener.Close() }, nil
}

func forwardDNS(relayAddr string, query []byte) ([]byte, error) {
	conn, err := net.DialTimeout("udp", relayAddr, 2*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), buf[:n]...), nil
}

func generateFeatureCertificate(dir string) (tls.Certificate, string, string, string, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", "", "", err
	}
	now := time.Now()
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{CommonName: "ferrox feature CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true, IsCA: true,
		SubjectKeyId: []byte{1, 2, 3, 4},
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, "", "", "", err
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", "", "", err
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		AuthorityKeyId: []byte{1, 2, 3, 4},
		DNSNames: []string{"localhost", "test.example.com"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caTemplate, &leafKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, "", "", "", err
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return tls.Certificate{}, "", "", "", err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	caPath := filepath.Join(dir, "ca.pem")
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	for path, contents := range map[string][]byte{
		caPath: caPEM, certPath: leafPEM, keyPath: keyPEM,
	} {
		if err := os.WriteFile(path, contents, 0o600); err != nil {
			return tls.Certificate{}, "", "", "", err
		}
	}
	cert, err := tls.X509KeyPair(leafPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, "", "", "", err
	}
	return cert, caPath, certPath, keyPath, nil
}

func startForcedTCPRelay(serverAddr string) (string, func(), error) {
	udpConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	addr := udpConn.LocalAddr().String()
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		_ = udpConn.Close()
		return "", nil, err
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, client, err := udpConn.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			questionEnd, err := skipName(buf[:n], 12)
			if err != nil || questionEnd+4 > n {
				continue
			}
			response := make([]byte, 12+questionEnd+4-12)
			copy(response[:12], buf[:12])
			response[2] = 0x82
			response[3] = 0x80
			binary.BigEndian.PutUint16(response[4:6], 1)
			binary.BigEndian.PutUint16(response[6:8], 0)
			binary.BigEndian.PutUint16(response[8:10], 0)
			binary.BigEndian.PutUint16(response[10:12], 0)
			copy(response[12:], buf[12:questionEnd+4])
			_, _ = udpConn.WriteTo(response, client)
		}
	}()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
				back, err := net.DialTimeout("tcp", serverAddr, 5*time.Second)
				if err != nil {
					_ = conn.Close()
					return
				}
				go func() {
					_, _ = io.Copy(back, conn)
					_ = back.Close()
				}()
				_, _ = io.Copy(conn, back)
				_ = conn.Close()
			}(conn)
		}
	}()
	return addr, func() {
		_ = udpConn.Close()
		_ = listener.Close()
	}, nil
}

func (s *featureSuite) testTCPFallback() error {
	server, err := s.startServer("tcp-fallback-server", "ferrox", nil, nil)
	if err != nil {
		return err
	}
	defer server.stop()
	forced, stopRelay, err := startForcedTCPRelay(server.addr)
	if err != nil {
		return err
	}
	defer stopRelay()
	if err := s.runFeatureClient("tcp-fallback", forced, map[string]any{
		"tcpBatch": true,
	}); err != nil {
		return err
	}
	s.pass("forced-TC DNS-over-TCP fallback")
	return nil
}

func (s *featureSuite) run() error {
	for _, engine := range s.engines {
		if err := s.testProbes(engine); err != nil {
			return err
		}
	}
	if err := s.testFerroxDomainsAndFallback(); err != nil {
		return err
	}
	if err := s.testTLS("dot", false); err != nil {
		return err
	}
	if err := s.testTLS("doh", true); err != nil {
		return err
	}
	if err := s.testTCPFallback(); err != nil {
		return err
	}
	for _, serverEngine := range s.engines {
		for _, mode := range []struct {
			name  string
			extra map[string]any
		}{
			{"cobs255", map[string]any{"encoding": "cobs255"}},
			{"base64ci", map[string]any{"encoding": "base64ci"}},
			{"batch", map[string]any{"batch": true}},
		} {
			if err := s.testClientMode(mode.name+"-"+serverEngine, serverEngine, mode.extra); err != nil {
				return err
			}
			s.pass(mode.name + " tunnel against " + serverEngine)
		}
	}
	return nil
}
