package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"

	dnstt "github.com/getlantern/dnstt"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "local TCP address")
	doh := flag.String("doh", "", "DoH resolver URL")
	domain := flag.String("domain", "", "tunnel domain")
	pubkey := flag.String("pubkey", "", "server public key")
	origin := flag.String("origin", "", "origin host:port for raw fetches")
	flag.Parse()

	d, err := dnstt.NewDNSTT(
		dnstt.WithTunnelDomain(*domain),
		dnstt.WithDoH(*doh),
		dnstt.WithPublicKey(*pubkey),
	)
	if err != nil {
		log.Fatal(err)
	}
	rt, err := d.NewRoundTripper(context.Background(), "")
	if err != nil {
		log.Fatal(err)
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("{\"addr\":%q}\n", ln.Addr().String())
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go serve(conn, rt, *origin)
	}
}

func serve(conn net.Conn, rt http.RoundTripper, origin string) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	line, err := reader.ReadString('\n')
	if err != nil {
		return
	}
	trimmed := strings.TrimSpace(line)
	if strings.HasPrefix(trimmed, "GET ") || strings.HasPrefix(trimmed, "POST ") ||
		strings.HasPrefix(trimmed, "HEAD ") || strings.HasPrefix(trimmed, "CONNECT ") {
		req, err := http.ReadRequest(bufio.NewReader(io.MultiReader(strings.NewReader(line), reader)))
		if err != nil {
			return
		}
		req.RequestURI = ""
		if req.URL.Scheme == "" {
			req.URL.Scheme = "http"
			req.URL.Host = req.Host
		}
		resp, err := rt.RoundTrip(req)
		if err != nil {
			return
		}
		defer resp.Body.Close()
		resp.Request = req
		_ = resp.Write(conn)
		return
	}
	n, err := strconv.Atoi(trimmed)
	if err != nil || n < 0 || n > 1<<24 {
		return
	}
	req, err := http.NewRequest("GET", "http://"+origin+"/pattern?size="+strconv.Itoa(n), nil)
	if err != nil {
		return
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(n)+1))
	if err != nil || len(body) != n {
		return
	}
	_, _ = conn.Write(body)
}
