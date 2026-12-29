// Layer 2 - Log Ingestion and Normalization
// Handles parsing raw logs from various sources and normalizing them
// into a unified Event format for correlation in Layer 3.

package ghostrace

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// LogParser parses raw log lines into Event structures.
type LogParser struct {
	// Source-specific parsing rules can be configured here
}

// NewLogParser creates a new LogParser instance.
func NewLogParser() *LogParser {
	return &LogParser{}
}

// ParseSSHLogin parses an SSH log line into an Event.
// Example input: "Failed password for root from 192.168.1.10 port 22 ssh2"
func (p *LogParser) ParseSSHLogin(line string) (Event, error) {
	e := Event{
		Timestamp: time.Now(),
		Source:    "ssh",
		Level:     "info",
		Message:   line,
	}

	// Parse "Failed password" events
	if strings.Contains(line, "Failed password") {
		e.Level = "warning"
		e.Message = "failed login attempt"

		// Extract IP address
		if idx := strings.Index(line, "from"); idx >= 0 {
			ipPart := strings.TrimSpace(line[idx+4:])
			// Remove port info if present
			if idx2 := strings.Index(ipPart, "port"); idx2 >= 0 {
				ipPart = strings.TrimSpace(ipPart[:idx2])
			}
			e.IP = strings.TrimSpace(ipPart)
		}

		// Extract username
		if idx := strings.Index(line, "for"); idx >= 0 {
			userPart := strings.TrimSpace(line[idx+3:])
			if idx2 := strings.Index(userPart, "port"); idx2 >= 0 {
				userPart = strings.TrimSpace(userPart[:idx2])
			}
			// Take first word as username
			if idx3 := strings.Index(userPart, " "); idx3 >= 0 {
				e.User = strings.TrimSpace(userPart[:idx3])
			} else {
				e.User = strings.TrimSpace(userPart)
			}
		}
	}

	// Parse "Accepted password" events
	if strings.Contains(line, "Accepted password") {
		e.Level = "info"
		e.Message = "successful login"

		// Extract IP address
		if idx := strings.Index(line, "from"); idx >= 0 {
			ipPart := strings.TrimSpace(line[idx+4:])
			if idx2 := strings.Index(ipPart, "port"); idx2 >= 0 {
				ipPart = strings.TrimSpace(ipPart[:idx2])
			}
			e.IP = strings.TrimSpace(ipPart)
		}

		// Extract username
		if idx := strings.Index(line, "for"); idx >= 0 {
			userPart := strings.TrimSpace(line[idx+3:])
			if idx2 := strings.Index(userPart, "port"); idx2 >= 0 {
				userPart = strings.TrimSpace(userPart[:idx2])
			}
			if idx3 := strings.Index(userPart, " "); idx3 >= 0 {
				e.User = strings.TrimSpace(userPart[:idx3])
			} else {
				e.User = strings.TrimSpace(userPart)
			}
		}
	}

	// Parse "pwned" or successful root login events
	if strings.Contains(line, "pwned") || (strings.Contains(line, "root") && strings.Contains(line, "session")) {
		e.Level = "critical"
		e.Message = "privilege escalation or shell execution"
	}

	return e, nil
}

// ParseSyslogLine parses a generic syslog line into an Event.
func (p *LogParser) ParseSyslogLine(line string) (Event, error) {
	e := Event{
		Timestamp: time.Now(),
		Source:    "syslog",
		Level:     "info",
		Message:   line,
	}

	// Very basic syslog parsing - format: <priority>timestamp hostname process[pid]: message
	if idx := strings.Index(line, ")"); idx >= 0 && idx < 50 {
		// Try to extract timestamp portion
		rest := strings.TrimSpace(line[idx+1:])
		parts := strings.SplitN(rest, " ", 3)
		if len(parts) >= 2 {
			// Parse timestamp like "Dec 21 10:15:30"
			if ts, err := time.Parse("Jan _2 15:04:05", parts[0]+" "+parts[1]); err == nil {
				e.Timestamp = ts
			}
			e.Message = parts[2]
		}
	}

	return e, nil
}

// ParseFirewallLine parses a firewall log line into an Event.
func (p *LogParser) ParseFirewallLine(line string) (Event, error) {
	e := Event{
		Timestamp: time.Now(),
		Source:    "firewall",
		Level:     "warning",
		Message:   line,
	}

	// Basic firewall log parsing
	// Example: "block tcp 192.168.1.100:54321 -> 10.0.0.5:22 flags SYN"
	if strings.Contains(line, "block") || strings.Contains(line, "allow") {
		e.Level = "warning"
	}

	// Extract IP addresses
	if idx := strings.Index(line, "192.168."); idx >= 0 {
		// Found a private IP, extract it
		start := idx
		end := start + 18 // 192.168.x.x format
		if end > len(line) {
			end = len(line)
		}
		e.IP = strings.TrimSpace(line[start:end])
	}

	if strings.Contains(line, "->") {
		// Directional notation found, extract destination IP
		parts := strings.Split(line, "->")
		if len(parts) >= 2 {
			right := strings.TrimSpace(parts[1])
			if idx := strings.Index(right, ":"); idx >= 0 {
				e.IP = strings.TrimSpace(right[:idx])
			} else {
				e.IP = strings.TrimSpace(right)
			}
		}
	}

	return e, nil
}

// ParseLine dispatches a raw log line to the appropriate parser based on content patterns.
func (p *LogParser) ParseLine(line string) (Event, error) {
	line = strings.TrimSpace(line)

	// Skip empty lines
	if line == "" {
		return Event{}, fmt.Errorf("empty log line")
	}

	// Try SSH parser first
	if strings.Contains(strings.ToLower(line), "ssh") || strings.Contains(strings.ToLower(line), "password") {
		return p.ParseSSHLogin(line)
	}

	// Try syslog parser
	if strings.Contains(line, ")") && (strings.Contains(line, "host") || strings.Contains(line, "process")) {
		return p.ParseSyslogLine(line)
	}

	// Try firewall parser
	if strings.Contains(strings.ToLower(line), "block") || strings.Contains(strings.ToLower(line), "allow") {
		return p.ParseFirewallLine(line)
	}

	// Default: treat as generic event
	return p.ParseSyslogLine(line)
}

// BatchParse processes multiple log lines and returns a slice of Events.
func (p *LogParser) BatchParse(lines []string) ([]Event, error) {
	var events []Event
	for _, line := range lines {
		e, err := p.ParseLine(line)
		if err != nil {
			// Continue parsing other lines even if one fails
			fmt.Printf("Warning: failed to parse line: %v\n", err)
			continue
		}
		events = append(events, e)
	}
	return events, nil
}

// ExtractIPFromLine extracts the first IP address found in a log line.
func ExtractIPFromLine(line string) string {
	// Simple IP pattern matching
	// This is a simplified version; in production use a proper regex library
	words := strings.Fields(line)
	for _, word := range words {
		if strings.Count(word, ".") == 3 {
			// Basic validation of IP format
			octets := strings.Split(word, ".")
			valid := true
			for _, octet := range octets {
				if n, err := strconv.Atoi(octet); err != nil || n < 0 || n > 255 {
					valid = false
					break
				}
			}
			if valid {
				return word
			}
		}
	}
	return ""
}

// ExtractUserFromLine extracts the username from a log line.
func ExtractUserFromLine(line string) string {
	// Common patterns: "for user", "user user", "as user"
	lineLower := strings.ToLower(line)

	if idx := strings.Index(lineLower, "for"); idx >= 0 {
		after := strings.TrimSpace(line[idx+3:])
		// Take first word
		if idx2 := strings.Index(after, " "); idx2 >= 0 {
			return strings.TrimSpace(after[:idx2])
		}
		return strings.TrimSpace(after)
	}

	if idx := strings.Index(lineLower, "user"); idx >= 0 {
		after := strings.TrimSpace(line[idx+4:])
		if idx2 := strings.Index(after, " "); idx2 >= 0 {
			return strings.TrimSpace(after[:idx2])
		}
		return strings.TrimSpace(after)
	}

	return ""
}

// AddTimestampToEvent sets the timestamp of an event, trying to parse it from the message if not set.
func AddTimestampToEvent(e *Event, timestampStr string) error {
	if e.Timestamp.IsZero() {
		if ts, err := time.Parse("2006-01-02T15:04:05Z", timestampStr); err == nil {
			e.Timestamp = ts
			return nil
		}
		if ts, err := time.Parse("2006-01-02 15:04:05", timestampStr); err == nil {
			e.Timestamp = ts
			return nil
		}
	}
	return fmt.Errorf("could not parse timestamp: %s", timestampStr)
}