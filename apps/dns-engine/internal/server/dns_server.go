package server

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/kurowall/kurodns/internal/policy"
	"github.com/kurowall/kurodns/internal/store"
	"github.com/miekg/dns"
)

type UpstreamResolver interface {
	Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, error)
}

type MiekgUpstreamResolver struct {
	Upstreams []string
	Client    *dns.Client
}

func NewMiekgUpstreamResolver(upstreams []string) *MiekgUpstreamResolver {
	return &MiekgUpstreamResolver{
		Upstreams: upstreams,
		Client: &dns.Client{
			Timeout: 3 * time.Second,
		},
	}
}

func (r *MiekgUpstreamResolver) Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	var lastErr error
	for _, upstream := range r.Upstreams {
		if strings.TrimSpace(upstream) == "" {
			continue
		}
		resp, _, err := r.Client.ExchangeContext(ctx, req, upstream)
		if err == nil && resp != nil {
			return resp, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no upstream resolvers configured")
	}
	return nil, lastErr
}

type Handler struct {
	Store    store.RuleStore
	Upstream UpstreamResolver
}

func (h *Handler) HandleDNSRequest(
	ctx context.Context,
	req *dns.Msg,
	groupID string,
	clientIP string,
	protocol string,
) *dns.Msg {
	if req == nil || len(req.Question) == 0 {
		resp := new(dns.Msg)
		if req != nil {
			resp.SetReply(req)
		}
		resp.Rcode = dns.RcodeFormatError
		return resp
	}

	q := req.Question[0]
	var rules *policy.CompiledGroupDnsRules
	if groupID != "" {
		loaded, err := h.Store.GetGroupRules(ctx, groupID)
		if err == nil {
			rules = loaded
		}
	}

	eval := policy.EvaluateQuery(q.Name, rules)
	switch eval.Action {
	case policy.ActionBlock:
		h.Store.RecordBlockEvent(ctx, store.BlockEvent{
			GroupID:   groupID,
			Domain:    policy.NormalizeDomain(q.Name),
			ClientIP:  clientIP,
			Protocol:  protocol,
			Reason:    eval.Reason,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})
		return buildBlockedReply(req, q)

	case policy.ActionCNAME:
		return h.buildCnameReply(ctx, req, q, eval.CnameTarget)

	default:
		resp, err := h.Upstream.Exchange(ctx, req)
		if err != nil {
			fail := new(dns.Msg)
			fail.SetReply(req)
			fail.Rcode = dns.RcodeServerFailure
			return fail
		}
		return resp
	}
}

func buildBlockedReply(req *dns.Msg, q dns.Question) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Authoritative = true

	switch q.Qtype {
	case dns.TypeA:
		resp.Answer = append(resp.Answer, &dns.A{
			Hdr: dns.RR_Header{
				Name:   q.Name,
				Rrtype: dns.TypeA,
				Class:  dns.ClassINET,
				Ttl:    30,
			},
			A: net.ParseIP("0.0.0.0").To4(),
		})
	case dns.TypeAAAA:
		resp.Answer = append(resp.Answer, &dns.AAAA{
			Hdr: dns.RR_Header{
				Name:   q.Name,
				Rrtype: dns.TypeAAAA,
				Class:  dns.ClassINET,
				Ttl:    30,
			},
			AAAA: net.ParseIP("::"),
		})
	default:
		resp.Rcode = dns.RcodeNameError
	}
	return resp
}

func (h *Handler) buildCnameReply(
	ctx context.Context,
	req *dns.Msg,
	q dns.Question,
	cnameTarget string,
) *dns.Msg {
	fqdnTarget := dns.Fqdn(cnameTarget)
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Authoritative = true
	resp.Answer = append(resp.Answer, &dns.CNAME{
		Hdr: dns.RR_Header{
			Name:   q.Name,
			Rrtype: dns.TypeCNAME,
			Class:  dns.ClassINET,
			Ttl:    60,
		},
		Target: fqdnTarget,
	})

	// Resolve target A/AAAA records upstream so clients immediately receive SafeSearch IPs.
	if q.Qtype == dns.TypeA || q.Qtype == dns.TypeAAAA {
		targetReq := new(dns.Msg)
		targetReq.SetQuestion(fqdnTarget, q.Qtype)
		if upResp, err := h.Upstream.Exchange(ctx, targetReq); err == nil && upResp != nil {
			resp.Answer = append(resp.Answer, upResp.Answer...)
		}
	}
	return resp
}

func (h *Handler) ServePlainDNS(w dns.ResponseWriter, r *dns.Msg) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	clientIP := extractRemoteIP(w.RemoteAddr())
	groupID, _ := h.Store.GetGroupByClientIP(ctx, clientIP)
	reply := h.HandleDNSRequest(ctx, r, groupID, clientIP, "dns-53")
	_ = w.WriteMsg(reply)
}

func (h *Handler) ServeDoT(baseDomain string) dns.HandlerFunc {
	suffix := "." + policy.NormalizeDomain(baseDomain)
	return func(w dns.ResponseWriter, r *dns.Msg) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()

		clientIP := extractRemoteIP(w.RemoteAddr())
		var dohToken string
		if connProvider, ok := w.(dns.ConnectionStater); ok {
			if st := connProvider.ConnectionState(); st != nil {
				sni := policy.NormalizeDomain(st.ServerName)
				if strings.HasSuffix(sni, suffix) {
					dohToken = strings.TrimSuffix(sni, suffix)
				}
			}
		}

		var groupID string
		if dohToken != "" {
			groupID, _ = h.Store.GetGroupByDohToken(ctx, dohToken)
		}
		if groupID == "" {
			groupID, _ = h.Store.GetGroupByClientIP(ctx, clientIP)
		}

		reply := h.HandleDNSRequest(ctx, r, groupID, clientIP, "dot-853")
		_ = w.WriteMsg(reply)
	}
}

func (h *Handler) DoHMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","service":"kurodns"}`))
	})
	mux.HandleFunc("/dns-query/", h.handleDoH)
	mux.HandleFunc("/dns-query", h.handleDoH)
	return mux
}

func (h *Handler) handleDoH(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()

	dohToken := strings.TrimPrefix(r.URL.Path, "/dns-query/")
	if dohToken == "/dns-query" || dohToken == "" {
		dohToken = ""
	}
	dohToken = strings.Trim(dohToken, "/")

	var wire []byte
	var err error

	switch r.Method {
	case http.MethodGet:
		dnsParam := r.URL.Query().Get("dns")
		if dnsParam == "" {
			http.Error(w, "missing dns query parameter", http.StatusBadRequest)
			return
		}
		wire, err = base64.RawURLEncoding.DecodeString(dnsParam)
	case http.MethodPost:
		defer r.Body.Close()
		wire, err = io.ReadAll(io.LimitReader(r.Body, 64*1024))
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if err != nil || len(wire) == 0 {
		http.Error(w, "invalid dns wire payload", http.StatusBadRequest)
		return
	}

	req := new(dns.Msg)
	if err := req.Unpack(wire); err != nil {
		http.Error(w, "malformed dns message", http.StatusBadRequest)
		return
	}

	clientIP := extractHTTPClientIP(r)
	var groupID string
	if dohToken != "" {
		groupID, _ = h.Store.GetGroupByDohToken(ctx, dohToken)
	}
	if groupID == "" {
		groupID, _ = h.Store.GetGroupByClientIP(ctx, clientIP)
	}

	reply := h.HandleDNSRequest(ctx, req, groupID, clientIP, "doh-443")
	packed, err := reply.Pack()
	if err != nil {
		http.Error(w, "failed to pack dns response", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/dns-message")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(packed)
}

func extractRemoteIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err == nil {
		return host
	}
	return addr.String()
}

func extractHTTPClientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		if len(parts) > 0 {
			return strings.TrimSpace(parts[0])
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}
