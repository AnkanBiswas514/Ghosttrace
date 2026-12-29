// Layer 3 - Event Correlation and Analysis
// Handles suspicious pattern identification, event correlation,
// severity scoring, timeline reconstruction, and investigation reporting.

package ghostrace

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Event represents a security event from log sources.
type Event struct {
	Timestamp time.Time
	Source    string // e.g., "ssh", "syslog", "firewall"
	Level     string // "info", "warning", "error", "critical"
	Message   string
	IP        string
	User      string
	Command   string
	SessionID string // for correlating events
}

// CorrelationResult holds the results of event correlation.
type CorrelationResult struct {
	Severity      string    // "low", "medium", "high", "critical"
	Score         int       // numeric severity score (0-100)
	RootCause     string    // description of root cause
	RelatedEvents []Event   // events that were correlated
	Timeline      []Event   // reconstructed timeline
	Explanation   string    // why the activity is suspicious
	Recommendations []string // recommended actions
}

// SeverityCategory groups events by risk level.
type SeverityCategory string

const (
	SeverityLow    SeverityCategory = "low"
	SeverityMedium SeverityCategory = "medium"
	SeverityHigh   SeverityCategory = "high"
	SeverityCritical SeverityCategory = "critical"
)

// Pattern matches a known suspicious pattern against events.
type Pattern struct {
	Name        string
	Description string
	// Conditions are checked against an Event; return true if matched.
	Conditions func(Event) bool
}

// Known patterns for common attack scenarios.
var KnownPatterns = []Pattern{
	{
		Name:        "SSH Brute Force",
		Description: "Multiple failed SSH login attempts followed by a successful login",
		Conditions: func(e Event) bool {
			return e.Source == "ssh" && strings.Contains(e.Message, "failed")
		},
	},
	{
		Name:        "Privilege Escalation",
		Description: "Successful login followed by suspicious command execution",
		Conditions: func(e Event) bool {
			return e.Source == "ssh" && (strings.Contains(e.Message, "sudo") || strings.Contains(e.Message, "chmod") || strings.Contains(e.Message, "chown"))
		},
	},
	{
		Name:        "Lateral Movement",
		Description: "Events sharing the same IP address across different users",
		Conditions: func(e Event) bool {
			return e.IP != "" && e.User != ""
		},
	},
}

// CorrelateEvents analyzes a slice of events and returns correlation results.
func CorrelateEvents(events []Event) *CorrelationResult {
	result := &CorrelationResult{
		RelatedEvents: events,
		Timeline:      reconstructTimeline(events),
	}

	// Identify known patterns
	patternMatches := identifyPatterns(events)
	if len(patternMatches) > 0 {
		result.RootCause = strings.Join(patternMatches, "; ")
	}

	// Correlate by IP and user
	correlatedByIP := correlateByIP(events)
	correlatedByUser := correlateByUser(events)

	// Combine correlated events
	var allCorrelated []Event
	allCorrelated = append(allCorrelated, correlatedByIP...)
	allCorrelated = append(allCorrelated, correlatedByUser...)

	// Remove duplicates
	seen := make(map[string]bool)
	var uniqueCorrelated []Event
	for _, e := range allCorrelated {
		key := e.Timestamp.String() + e.Message
		if !seen[key] {
			seen[key] = true
			uniqueCorrelated = append(uniqueCorrelated, e)
		}
	}
	result.RelatedEvents = uniqueCorrelated

	// Assign severity
	result.Score = calculateSeverityScore(events, correlatedByIP, correlatedByUser)
	result.Severity = severityFromScore(result.Score)

	// Generate explanation
	result.Explanation = generateExplanation(events, result.Severity, patternMatches)

	// Generate recommendations
	result.Recommendations = generateRecommendations(events, result.Severity)

	// Sort timeline
	sort.Slice(result.Timeline, func(i, j int) bool {
		return result.Timeline[i].Timestamp.Before(result.Timeline[j].Timestamp)
	})

	return result
}

// identifyPatterns checks events against known attack patterns.
func identifyPatterns(events []Event) []string {
	var matches []string
	for _, pattern := range KnownPatterns {
		for _, e := range events {
			if pattern.Conditions(e) {
				matches = append(matches, pattern.Name)
				break // only record each pattern once
			}
		}
	}
	return matches
}

// correlateByIP groups events sharing the same IP address.
func correlateByIP(events []Event) []Event {
	ipGroups := make(map[string][]Event)
	for _, e := range events {
		if e.IP != "" {
			ipGroups[e.IP] = append(ipGroups[e.IP], e)
		}
	}

	var correlated []Event
	for _, group := range ipGroups {
		if len(group) > 1 {
			correlated = append(correlated, group...)
		}
	}
	return correlated
}

// correlateByUser groups events sharing the same user across different sources.
func correlateByUser(events []Event) []Event {
	userGroups := make(map[string][]Event)
	for _, e := range events {
		if e.User != "" {
			userGroups[e.User] = append(userGroups[e.User], e)
		}
	}

	var correlated []Event
	for _, group := range userGroups {
		if len(group) > 1 {
			correlated = append(correlated, group...)
		}
	}
	return correlated
}

// calculateSeverityScore computes a numeric severity score (0-100).
func calculateSeverityScore(events []Event, correlatedByIP []Event, correlatedByUser []Event) int {
	score := 0

	// Base score per event
	for _, e := range events {
		switch {
		case strings.Contains(e.Message, "failed") && e.Source == "ssh":
			score += 15 // failed login
		case e.Source == "ssh" && (strings.Contains(e.Message, "sudo") || strings.Contains(e.Message, "chmod") || strings.Contains(e.Message, "chown")):
			score += 30 // suspicious command after login
		case e.Source == "ssh" && strings.Contains(e.Message, "failed"):
			score += 10
		default:
			score += 5
		}
	}

	// Correlation multipliers
	if len(correlatedByIP) > 2 {
		score += 20 // multiple events from same IP
	}
	if len(correlatedByUser) > 2 {
		score += 20 // same user across multiple events
	}

	// Pattern bonuses
	patterns := identifyPatterns(events)
	if len(patterns) > 0 {
		for range patterns {
			score += 15 // known attack pattern
		}
	}

	// Cap at 100
	if score > 100 {
		score = 100
	}
	return score
}

// severityFromScore maps a numeric score to a severity category.
func severityFromScore(score int) string {
	switch {
	case score >= 80:
		return string(SeverityCritical)
	case score >= 50:
		return string(SeverityHigh)
	case score >= 25:
		return string(SeverityMedium)
	default:
		return string(SeverityLow)
	}
}

// reconstructTimeline orders events chronologically and fills gaps.
func reconstructTimeline(events []Event) []Event {
	if len(events) == 0 {
		return nil
	}

	timeline := make([]Event, len(events))
	copy(timeline, events)

	// Sort by timestamp
	sort.Slice(timeline, func(i, j int) bool {
		return timeline[i].Timestamp.Before(timeline[j].Timestamp)
	})

	// Fill missing timestamps with interpolated events
	// (placeholder for future enhancement)

	return timeline
}

// generateExplanation creates a human-readable explanation of why activity is suspicious.
func generateExplanation(events []Event, severity string, patterns []string) string {
	var builder strings.Builder

	builder.WriteString("Suspicious activity detected:\n")

	// Describe the pattern
	if len(patterns) > 0 {
		builder.WriteString("- Pattern: ")
		builder.WriteString(strings.Join(patterns, ", "))
		builder.WriteString("\n")
	}

	// Describe events
	builder.WriteString("- Total events analyzed: ")
	builder.WriteString(string(rune(len(events)+'0')))
	builder.WriteString("\n")

	// Check for SSH brute force
	failedLogins := 0
	successfulLogins := 0
	commandsExecuted := 0
	for _, e := range events {
		if strings.Contains(e.Message, "failed") && e.Source == "ssh" {
			failedLogins++
		} else if e.Source == "ssh" && !strings.Contains(e.Message, "failed") {
			successfulLogins++
		}
		if strings.Contains(e.Message, "sudo") || strings.Contains(e.Message, "chmod") || strings.Contains(e.Message, "chown") {
			commandsExecuted++
		}
	}

	if failedLogins > 0 {
		builder.WriteString("- Failed SSH login attempts: ")
		builder.WriteString(string(rune(failedLogins)+'0'))
		builder.WriteString("\n")
	}
	if successfulLogins > 0 {
		builder.WriteString("- Successful SSH login: ")
		builder.WriteString(string(rune(successfulLogins)+'0'))
		builder.WriteString("\n")
	}
	if commandsExecuted > 0 {
		builder.WriteString("- Suspicious commands executed (sudo/chmod/chown): ")
		builder.WriteString(string(rune(commandsExecuted)+'0'))
		builder.WriteString("\n")
	}

	// IP correlation
	ipCount := 0
	for _, e := range events {
		if e.IP != "" {
			ipCount++
		}
	}
	if ipCount > 1 {
		builder.WriteString("- Events correlate across " + string(rune(ipCount)+'0') + " events with IP addresses\n")
	}

	// User correlation
	userCount := 0
	for _, e := range events {
		if e.User != "" {
			userCount++
		}
	}
	if userCount > 1 {
		builder.WriteString("- Events involve ")
		builder.WriteString(string(rune(userCount)+'0'))
		builder.WriteString(" different users\n")
	}

	// Severity-specific details
	sevCat := SeverityCategory(severity)
	switch sevCat {
	case SeverityCritical:
		builder.WriteString("- CRITICAL: Multiple attack indicators suggest active exploitation attempt\n")
	case SeverityHigh:
		builder.WriteString("- HIGH: Strong indicators of compromise or targeted attack\n")
	case SeverityMedium:
		builder.WriteString("- MEDIUM: Suspicious activity warranting investigation\n")
	case SeverityLow:
		builder.WriteString("- LOW: Minor anomalies, possibly benign\n")
	}

	return builder.String()
}

// generateRecommendations provides actionable recommendations based on the analysis.
func generateRecommendations(events []Event, severity string) []string {
	var recs []string

	sevCat := SeverityCategory(severity)

	switch sevCat {
	case SeverityCritical:
		recs = append(recs, "Immediately isolate the affected system from the network")
		recs = append(recs, "Capture full memory dump and disk image for forensic analysis")
		recs = append(recs, "Block the offending IP address at the firewall/load balancer")
		recs = append(recs, "Reset credentials for all affected user accounts")
		recs = append(recs, "Review authentication logs for the entire infrastructure")
	case SeverityHigh:
		recs = append(recs, "Investigate the source IP and user account immediately")
		recs = append(recs, "Enable enhanced logging on the affected system")
		recs = append(recs, "Implement rate limiting for SSH authentication")
		recs = append(recs, "Review and harden SSH configuration (disable root login, enforce key-based auth)")
	case SeverityMedium:
		recs = append(recs, "Monitor the affected user account for additional suspicious activity")
		recs = append(recs, "Audit SSH key authorization files for unauthorized keys")
		recs = append(recs, "Consider implementing fail2ban or similar intrusion prevention")
	case SeverityLow:
		recs = append(recs, "Log the anomaly for trend analysis")
		recs = append(recs, "Ensure all systems are patched to latest security levels")
	}

	// Generic recommendations if none added
	if len(recs) == 0 {
		recs = append(recs, "Review the suspicious events and determine if baseline behavior")
		recs = append(recs, "Implement continuous monitoring for similar patterns")
	}

	return recs
}

// Report generates a complete investigation report as a string.
func Report(result *CorrelationResult) string {
	var builder strings.Builder

	builder.WriteString("========================================\n")
	builder.WriteString("  GhostTrace - Investigation Report\n")
	builder.WriteString("========================================\n\n")

	builder.WriteString("Timestamp Generated: ")
	builder.WriteString(time.Now().Format(time.RFC1123))
	builder.WriteString("\n\n")

	builder.WriteString("1. EXECUTIVE SUMMARY\n")
	builder.WriteString("-------------------\n")
	builder.WriteString("Severity: ")
	builder.WriteString(result.Severity)
	builder.WriteString("\n")
	builder.WriteString("Score: " + fmt.Sprintf("%d", result.Score) + "/100\n")
	builder.WriteString("Root Cause: ")
	builder.WriteString(result.RootCause)
	builder.WriteString("\n\n")

	builder.WriteString("2. RECONSTRUCTED TIMELINE\n")
	builder.WriteString("-------------------------\n")
	for i, e := range result.Timeline {
		builder.WriteString(fmt.Sprintf("%d. [%s] %s - %s\n",
			i+1, e.Timestamp.Format("15:04:05"), e.Source, e.Message))
	}
	builder.WriteString("\n")

	builder.WriteString("3. CORRELATED EVENTS\n")
	builder.WriteString("--------------------\n")
	for i, e := range result.RelatedEvents {
		builder.WriteString(fmt.Sprintf("%d. [%s] %s\n",
			i+1, e.Source, e.Message))
	}
	builder.WriteString("\n")

	builder.WriteString("4. SUSPICION EXPLANATION\n")
	builder.WriteString("------------------------\n")
	builder.WriteString(result.Explanation + "\n\n")

	builder.WriteString("5. RECOMMENDED ACTIONS\n")
	builder.WriteString("----------------------\n")
	for i, rec := range result.Recommendations {
		builder.WriteString(fmt.Sprintf("%d. %s\n", i+1, rec))
	}
	builder.WriteString("\n")

	builder.WriteString("6. AFFECTED INDICATORS\n")
	builder.WriteString("----------------------\n")
	ipSet := make(map[string]bool)
	userSet := make(map[string]bool)
	for _, e := range result.RelatedEvents {
		if e.IP != "" {
			ipSet[e.IP] = true
		}
		if e.User != "" {
			userSet[e.User] = true
		}
	}
	for ip := range ipSet {
		builder.WriteString("- IP: ")
		builder.WriteString(ip)
		builder.WriteString("\n")
	}
	for user := range userSet {
		builder.WriteString("- User: ")
		builder.WriteString(user)
		builder.WriteString("\n")
	}

	builder.WriteString("\n========================================\n")
	builder.WriteString("  End of Investigation Report\n")
	builder.WriteString("========================================\n")

	return builder.String()
}

// ExportEvents exports events to a format suitable for external tools.
func ExportEvents(events []Event) string {
	var builder strings.Builder
	for i, e := range events {
		builder.WriteString(fmt.Sprintf("%d|%s|%s|%s|%s|%s|%s|%s\n",
			i+1,
			e.Timestamp.Format(time.RFC3339),
			e.Source,
			e.Level,
			e.IP,
			e.User,
			e.Command,
			e.Message))
	}
	return builder.String()
}