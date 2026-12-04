package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/kurowall/kurodns/internal/policy"
	"github.com/kurowall/kurodns/internal/store"
	"github.com/miekg/dns"
)

type fakeRuleStore struct {
	dohMap map[string]string
	ipMap  map[string]string
	rules  map[string]*policy.CompiledGroupDnsRules
	events []store.BlockEvent
}

func (f *fakeRuleStore) GetGroupByDohToken(_ context.Context, tok string) (string, error) {
	return f.dohMap[tok], nil
}

func (f *fakeRuleStore) GetGroupByClientIP(_ context.Context, ip string) (string, error) {
	return f.ipMap[ip], nil
}

func (f *fakeRuleStore) GetGroupRules(_ context.Context, groupID string) (*policy.CompiledGroupDnsRules, error) {
	return f.rules[groupID], nil
}

func (f *fakeRuleStore) RecordBlockEvent(_ context.Context, ev store.BlockEvent) {
	f.events = append(f.events, ev)
}

type fakeUpstream struct{}

func (u *fakeUpstream) Exchange(_ context.Context, req *dns.Msg) (*dns.Msg, error) {
	resp := new(dns.Msg)
	resp.SetReply(req)
	q := req.Question[0]
	if q.Qtype == dns.TypeA {
		resp.Answer = append(resp.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("93.184.216.34").To4(),
		})
	}
	return resp, nil
}

func TestDoH_PostAndGet_BlockingAllowedAndCname(t *testing.T) {
	st := &fakeRuleStore{
		dohMap: map[string]string{"tok-family-1": "grp-1"},
		ipMap:  map[string]string{"102.89.10.5": "grp-1"},
		rules: map[string]*policy.CompiledGroupDnsRules{
			"grp-1": {
				GroupID:        "grp-1",
				ActiveMode:     "normal",
				BlockedDomains: []string{"rbxcdn.com"},
				CnameOverrides: map[string]string{"google.com": "forcesafesearch.google.com"},
			},
		},
	}

	h := &Handler{Store: st, Upstream: &fakeUpstream{}}
	mux := h.DoHMux()

	// 1. POST DoH for blocked KuroPack domain -> 0.0.0.0 and block event recorded
	blockedReq := new(dns.Msg)
	blockedReq.SetQuestion("assets.rbxcdn.com.", dns.TypeA)
	wire, _ := blockedReq.Pack()

	req := httptest.NewRequest(http.MethodPost, "/dns-query/tok-family-1", bytes.NewReader(wire))
	req.Header.Set("Content-Type", "application/dns-message")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	resp := new(dns.Msg)
	if err := resp.Unpack(rec.Body.Bytes()); err != nil {
		t.Fatalf("unpack failed: %v", err)
	}
	if len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != "0.0.0.0" {
		t.Fatalf("expected 0.0.0.0 sinkhole, got %+v", resp.Answer)
	}
	if len(st.events) != 1 || st.events[0].Protocol != "doh-443" {
		t.Fatalf("expected 1 doh-443 block event, got %+v", st.events)
	}

	// 2. GET DoH for SafeSearch CNAME domain -> CNAME + resolved upstream A record
	cnameReq := new(dns.Msg)
	cnameReq.SetQuestion("www.google.com.", dns.TypeA)
	cnameWire, _ := cnameReq.Pack()
	getReq := httptest.NewRequest(
		http.MethodGet,
		"/dns-query/tok-family-1?dns="+base64.RawURLEncoding.EncodeToString(cnameWire),
		nil,
	)
	getRec := httptest.NewRecorder()
	mux.ServeHTTP(getRec, getReq)

	cnameResp := new(dns.Msg)
	_ = cnameResp.Unpack(getRec.Body.Bytes())
	if len(cnameResp.Answer) != 2 {
		t.Fatalf("expected CNAME + A answer, got %+v", cnameResp.Answer)
	}
	if cnameResp.Answer[0].(*dns.CNAME).Target != "forcesafesearch.google.com." {
		t.Fatalf("unexpected CNAME target: %+v", cnameResp.Answer[0])
	}

	// 3. Plain DNS Source-IP fallback allows normal domains
	allowReq := new(dns.Msg)
	allowReq.SetQuestion("example.org.", dns.TypeA)
	allowResp := h.HandleDNSRequest(context.Background(), allowReq, "grp-1", "102.89.10.5", "dns-53")
	if len(allowResp.Answer) != 1 || allowResp.Answer[0].(*dns.A).A.String() != "93.184.216.34" {
		t.Fatalf("expected upstream IP 93.184.216.34, got %+v", allowResp.Answer)
	}
}
