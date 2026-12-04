package policy

import (
	"strings"
)

type CompiledGroupDnsRules struct {
	GroupID                string            `json:"groupId"`
	DohToken               string            `json:"dohToken"`
	ActiveMode             string            `json:"activeMode"`
	SuperdevHardLocked     bool              `json:"superdevHardLocked"`
	ZeroTrustAllowlistOnly bool              `json:"zeroTrustAllowlistOnly"`
	LockdownActive         bool              `json:"lockdownActive"`
	BlockedDomains         []string          `json:"blockedDomains"`
	AllowedDomains         []string          `json:"allowedDomains"`
	CnameOverrides         map[string]string `json:"cnameOverrides"`
	CompiledAtIso          string            `json:"compiledAtIso"`
}

type Action string

const (
	ActionAllow Action = "allow"
	ActionBlock Action = "block"
	ActionCNAME Action = "cname"
)

type EvaluationResult struct {
	Action      Action
	Reason      string
	CnameTarget string
}

func NormalizeDomain(name string) string {
	trimmed := strings.TrimSpace(strings.ToLower(name))
	return strings.TrimSuffix(trimmed, ".")
}

func matchLongestSuffix(domain string, patterns []string) int {
	bestLen := 0
	for _, raw := range patterns {
		pat := strings.TrimPrefix(NormalizeDomain(raw), "*.")
		if pat == "" {
			continue
		}
		if domain == pat || strings.HasSuffix(domain, "."+pat) {
			if len(pat) > bestLen {
				bestLen = len(pat)
			}
		}
	}
	return bestLen
}

func matchCname(domain string, overrides map[string]string) string {
	bestLen := 0
	bestTarget := ""
	for rawKey, target := range overrides {
		pat := strings.TrimPrefix(NormalizeDomain(rawKey), "*.")
		if pat == "" || target == "" {
			continue
		}
		if domain == pat || strings.HasSuffix(domain, "."+pat) {
			if len(pat) > bestLen {
				bestLen = len(pat)
				bestTarget = NormalizeDomain(target)
			}
		}
	}
	return bestTarget
}

// EvaluateQuery determines whether a DNS query should be allowed, blocked, or CNAME-rewritten
// for a given group's compiled KuroWall rules.
func EvaluateQuery(qname string, rules *CompiledGroupDnsRules) EvaluationResult {
	if rules == nil {
		return EvaluationResult{Action: ActionAllow, Reason: "no_group_rules"}
	}

	domain := NormalizeDomain(qname)
	if domain == "" {
		return EvaluationResult{Action: ActionAllow, Reason: "empty_domain"}
	}

	blockMatchLen := matchLongestSuffix(domain, rules.BlockedDomains)
	allowMatchLen := matchLongestSuffix(domain, rules.AllowedDomains)

	if rules.LockdownActive || rules.ActiveMode == "bedtime_lockdown" {
		if allowMatchLen > blockMatchLen {
			return checkCnameOrAllow(domain, rules.CnameOverrides, "lockdown_allowlist")
		}
		return EvaluationResult{Action: ActionBlock, Reason: "bedtime_lockdown"}
	}

	if rules.ZeroTrustAllowlistOnly || rules.ActiveMode == "study_work_only" {
		if blockMatchLen >= allowMatchLen && blockMatchLen > 0 {
			return EvaluationResult{Action: ActionBlock, Reason: "blocked_domain"}
		}
		if allowMatchLen > 0 {
			return checkCnameOrAllow(domain, rules.CnameOverrides, "study_work_allowlist")
		}
		return EvaluationResult{Action: ActionBlock, Reason: "zero_trust_allowlist"}
	}

	// Normal mode: longest matching domain suffix breaks ties between block & allow.
	if blockMatchLen > allowMatchLen {
		return EvaluationResult{Action: ActionBlock, Reason: "blocked_domain"}
	}

	return checkCnameOrAllow(domain, rules.CnameOverrides, "allowed")
}

func checkCnameOrAllow(domain string, overrides map[string]string, reason string) EvaluationResult {
	if target := matchCname(domain, overrides); target != "" && target != domain {
		return EvaluationResult{
			Action:      ActionCNAME,
			Reason:      "cname_safesearch",
			CnameTarget: target,
		}
	}
	return EvaluationResult{Action: ActionAllow, Reason: reason}
}
