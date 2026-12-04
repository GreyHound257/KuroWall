package main

import (
	"crypto/tls"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/kurowall/kurodns/internal/server"
	"github.com/kurowall/kurodns/internal/store"
	"github.com/miekg/dns"
	"github.com/redis/go-redis/v9"
)

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func main() {
	redisURL := envOr("REDIS_URL", "redis://localhost:6379")
	opts, err := redis.ParseURL(redisURL)
	if err != nil {
		log.Fatalf("invalid REDIS_URL: %v", err)
	}
	redisClient := redis.NewClient(opts)

	ruleStore := store.NewRedisRuleStore(redisClient, 10*time.Second)
	upstreams := []string{
		envOr("DNS_UPSTREAM_1", "1.1.1.1:53"),
		envOr("DNS_UPSTREAM_2", "9.9.9.9:53"),
	}
	handler := &server.Handler{
		Store:    ruleStore,
		Upstream: server.NewMiekgUpstreamResolver(upstreams),
	}

	dnsAddr := envOr("DNS_LISTEN_ADDR", ":53")
	dohAddr := envOr("DOH_LISTEN_ADDR", ":8053")
	dotAddr := envOr("DOT_LISTEN_ADDR", ":853")
	dnsDomain := envOr("DNS_DOMAIN", "dns.kurowall.local")

	udpServer := &dns.Server{
		Addr:    dnsAddr,
		Net:     "udp",
		Handler: dns.HandlerFunc(handler.ServePlainDNS),
	}
	tcpServer := &dns.Server{
		Addr:    dnsAddr,
		Net:     "tcp",
		Handler: dns.HandlerFunc(handler.ServePlainDNS),
	}

	go func() {
		log.Printf("KuroDNS UDP listening on %s", dnsAddr)
		if err := udpServer.ListenAndServe(); err != nil {
			log.Printf("KuroDNS UDP stopped: %v", err)
		}
	}()

	go func() {
		log.Printf("KuroDNS TCP listening on %s", dnsAddr)
		if err := tcpServer.ListenAndServe(); err != nil {
			log.Printf("KuroDNS TCP stopped: %v", err)
		}
	}()

	dohServer := &http.Server{
		Addr:         dohAddr,
		Handler:      handler.DoHMux(),
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 5 * time.Second,
	}
	go func() {
		log.Printf("KuroDNS DoH listening on %s", dohAddr)
		if err := dohServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("KuroDNS DoH stopped: %v", err)
		}
	}()

	certFile := os.Getenv("DOT_CERT_FILE")
	keyFile := os.Getenv("DOT_KEY_FILE")
	var dotServer *dns.Server
	if certFile != "" && keyFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			log.Fatalf("failed to load DoT TLS cert/key: %v", err)
		}
		dotServer = &dns.Server{
			Addr:      dotAddr,
			Net:       "tcp-tls",
			TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
			Handler:   handler.ServeDoT(dnsDomain),
		}
		go func() {
			log.Printf("KuroDNS DoT listening on %s", dotAddr)
			if err := dotServer.ListenAndServe(); err != nil {
				log.Printf("KuroDNS DoT stopped: %v", err)
			}
		}()
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig

	log.Println("Shutting down KuroDNS...")
	_ = udpServer.Shutdown()
	_ = tcpServer.Shutdown()
	_ = dohServer.Close()
	if dotServer != nil {
		_ = dotServer.Shutdown()
	}
}
