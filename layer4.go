// Layer 4 - Command Line Interface
// Provides a CLI for interacting with the GhostTrace forensic analysis platform.
// Allows users to input logs, run correlation analysis, and view investigation reports.

package ghostrace

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

// CLI provides command-line interface for GhostTrace.
type CLI struct {
	parser *LogParser
}

// NewCLI creates a new CLI instance.
func NewCLI() *CLI {
	return &CLI{
		parser: NewLogParser(),
	}
}

// Run starts the CLI interactive mode.
func (c *CLI) Run() {
	fmt.Println("=== GhostTrace - Digital Forensics & Security Event Correlation ===")
	fmt.Println("Enter log lines one at a time (or 'done' to finish):")
	fmt.Println()

	// Collect log lines
	var lines []string
	scanner := bufio.NewScanner(os.Stdin)

	for {
		fmt.Print("> ")
		if !scanner.Scan() {
			break
		}
		line := scanner.Text()
		if strings.ToLower(line) == "done" {
			break
		}
		lines = append(lines, line)
	}

	if len(lines) == 0 {
		fmt.Println("No log lines entered. Exiting.")
		return
	}

	// Parse events
	fmt.Println("\n--- Parsing Events ---")
	events, err := c.parser.BatchParse(lines)
	if err != nil {
		fmt.Printf("Error parsing logs: %v\n", err)
		return
	}

	fmt.Printf("Parsed %d events.\n", len(events))

	// Correlate events
	fmt.Println("\n--- Correlating Events ---")
	result := CorrelateEvents(events)

	// Display results
	fmt.Println("\n=== Investigation Report ===")
	fmt.Println(result.Explanation)
	fmt.Printf("Severity: %s (Score: %d/100)\n", result.Severity, result.Score)
	fmt.Printf("Root Cause: %s\n", result.RootCause)

	// Ask if user wants full report
	fmt.Print("\nGenerate full report? (y/n): ")
	var response string
	fmt.Scanln(&response)

	if strings.ToLower(response) == "y" || strings.ToLower(response) == "yes" {
		fmt.Println("\n" + Report(result))
	}

	fmt.Println("\n=== End of GhostTrace Analysis ===")
}

// ProcessLogs processes a list of log lines and returns a correlation result.
func (c *CLI) ProcessLogs(lines []string) *CorrelationResult {
	events, _ := c.parser.BatchParse(lines)
	return CorrelateEvents(events)
}

// InteractiveAnalysis runs an interactive analysis session.
func InteractiveAnalysis() {
	cli := NewCLI()
	cli.Run()
}

// CLI help text
const cliHelp = `GhostTrace CLI - Digital Forensics & Security Event Correlation

Usage:
  Enter log lines one at a time. Type 'done' when finished.

The system will:
  1. Parse the logs from various sources (SSH, syslog, firewall)
  2. Correlate suspicious events by IP and user
  3. Identify known attack patterns
  4. Calculate severity score (0-100)
  5. Reconstruct a timeline of events
  6. Generate an investigation report

Commands:
  - Enter any log line to parse and analyze
  - Type 'done' to finish input and generate report
  - Type 'help' for this help message

Example log lines:
  Failed password for root from 192.168.1.100 port 22 ssh2
  Accepted password for admin from 10.0.0.5 port 22 ssh2
  command executed: sudo ls -la
`