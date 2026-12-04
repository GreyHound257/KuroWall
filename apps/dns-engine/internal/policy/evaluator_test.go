package policy

import "testing"

func TestEvaluateQuery_NormalAndKuroPacksSubdomains(t *testing.T) {
	rules := &CompiledGroupDnsRules{
		GroupID:        "grp-1",
		ActiveMode:     "normal",
		BlockedDomains: []string{"roblox.com", "rbxcdn.com"},
		AllowedDomains: []string{"apis.roblox.com"},
		CnameOverrides: map[string]string{
			"google.com": "forcesafesearch.google.com",
		},
	}

	// Subdomain of blocked domain is blocked
	if res := EvaluateQuery("gamejoin.roblox.com.", rules); res.Action != ActionBlock {
		t.Fatalf("expected ActionBlock for gamejoin.roblox.com, got %v", res.Action)
	}

	// Explicit longer subdomain override is allowed
	if res := EvaluateQuery("apis.roblox.com.", rules); res.Action != ActionAllow {
		t.Fatalf("expected ActionAllow for apis.roblox.com, got %v", res.Action)
	}

	// SafeSearch CNAME override
	res := EvaluateQuery("www.google.com.", rules)
	if res.Action != ActionCNAME || res.CnameTarget != "forcesafesearch.google.com" {
		t.Fatalf("expected CNAME to forcesafesearch.google.com, got %+v", res)
	}

	// Unrelated domain is allowed
	if res := EvaluateQuery("khanacademy.org.", rules); res.Action != ActionAllow {
		t.Fatalf("expected ActionAllow for khanacademy.org, got %v", res.Action)
	}
}

func TestEvaluateQuery_StudyWorkZeroTrustAndBedtimeLockdown(t *testing.T) {
	studyRules := &CompiledGroupDnsRules{
		GroupID:                "grp-2",
		ActiveMode:             "study_work_only",
		ZeroTrustAllowlistOnly: true,
		AllowedDomains:         []string{"wikipedia.org"},
		BlockedDomains:         []string{"en.wikipedia.org"},
	}

	if res := EvaluateQuery("docs.wikipedia.org.", studyRules); res.Action != ActionAllow {
		t.Fatalf("expected ActionAllow for docs.wikipedia.org, got %v", res.Action)
	}
	if res := EvaluateQuery("en.wikipedia.org.", studyRules); res.Action != ActionBlock {
		t.Fatalf("expected ActionBlock for explicitly blocked en.wikipedia.org, got %v", res.Action)
	}
	if res := EvaluateQuery("twitch.tv.", studyRules); res.Action != ActionBlock || res.Reason != "zero_trust_allowlist" {
		t.Fatalf("expected zero_trust_allowlist block for twitch.tv, got %+v", res)
	}

	bedtimeRules := &CompiledGroupDnsRules{
		GroupID:        "grp-2",
		ActiveMode:     "bedtime_lockdown",
		LockdownActive: true,
	}
	if res := EvaluateQuery("wikipedia.org.", bedtimeRules); res.Action != ActionBlock || res.Reason != "bedtime_lockdown" {
		t.Fatalf("expected bedtime_lockdown block, got %+v", res)
	}
}
