package scanner

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/bryanparreira/davoid/internal/engagement"
	"github.com/bryanparreira/davoid/internal/modules/ui"
	"github.com/bryanparreira/davoid/internal/nmaputil"
	"github.com/bryanparreira/davoid/internal/notify"
	"github.com/bryanparreira/davoid/internal/targets"
)

type nvdResponse struct {
	Vulnerabilities []struct {
		Cve struct {
			ID          string `json:"id"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Metrics struct {
				CvssMetricV31 []struct {
					CvssData struct {
						BaseScore    float64 `json:"baseScore"`
						BaseSeverity string  `json:"baseSeverity"`
					} `json:"cvssData"`
				} `json:"cvssMetricV31"`
			} `json:"metrics"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

func Run() error {
	ui.Header("Net-Mapper — Nmap Tactical Orchestrator")

	if !nmaputil.Available() {
		ui.Fail("nmap not found. Install: brew install nmap (macOS) or apt install nmap (Linux)")
		return nil
	}

	target := ui.Prompt("Target (IP / CIDR / hostname)")
	if target == "" {
		ui.Fail("No target specified.")
		return nil
	}

	scanType := ui.SelectDefault("Scan Type", []string{
		"Quick Scan       (-sV -T4 top 1000 ports)",
		"Full Audit       (-sS -sV -sC -O all ports)",
		"Stealth SYN      (-sS -T2)",
		"UDP Scan         (-sU top 200 ports)",
		"Vuln Scripts     (-sV --script=vuln)",
	}, 0)
	if scanType < 0 {
		return nil
	}

	args := map[int][]string{
		0: {"-sV", "-T4", "--open"},
		1: {"-sS", "-sV", "-sC", "-O", "-p-", "--open"},
		2: {"-sS", "-T2", "--open"},
		3: {"-sU", "--top-ports", "200", "--open"},
		4: {"-sV", "--script=vuln", "--open"},
	}

	ui.Info(fmt.Sprintf("Scanning %s — this may take a while...", target))
	fmt.Println()

	type scanDone struct {
		res *nmaputil.Result
		err error
	}
	done := make(chan scanDone, 1)
	go func() {
		res, err := nmaputil.Run(target, args[scanType])
		done <- scanDone{res, err}
	}()

	spin := []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
	i := 0
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()

	var scan *nmaputil.Result
loop:
	for {
		select {
		case d := <-done:
			fmt.Print("\r\033[K")
			if d.err != nil {
				ui.Fail(fmt.Sprintf("nmap error: %v", d.err))
				return nil
			}
			scan = d.res
			break loop
		case <-ticker.C:
			fmt.Printf("\r  %s  Scanning %s...", spin[i%len(spin)], target)
			i++
		}
	}

	fmt.Println()
	ui.Divider()
	ui.Info("Scan Results + CVE Lookup")
	ui.Divider()

	eng, _ := engagement.Active()

	for _, host := range scan.Hosts {
		fmt.Println()
		fmt.Printf("  %s  %s\n", ui.Green.Render("HOST"), ui.Bold.Render(host.IP))

		if host.OS != "" {
			fmt.Printf("  %s  %s\n", ui.Cyan.Render("OS  "), host.OS)
		}

		for _, p := range host.Ports {
			svc := p.Service
			if p.Product != "" {
				svc = p.Product
				if p.Version != "" {
					svc += " " + p.Version
				}
			}
			fmt.Printf("    %s/%s  %s  %s\n",
				ui.Yellow.Render(fmt.Sprintf("%d", p.Port)),
				p.Proto,
				ui.Green.Render("open"),
				svc,
			)

			// CVE lookup for versioned services
			if p.Product != "" && p.Version != "" {
				cves := lookupCVE(p.Product, p.Version)
				for _, c := range cves {
					fmt.Printf("      %s  %s  %s\n",
						ui.Red.Render(c.id),
						ui.Yellow.Render(fmt.Sprintf("[%.1f %s]", c.score, c.severity)),
						truncate(c.desc, 70),
					)
					if eng != nil {
						sev := "INFO"
						if c.score >= 9.0 {
							sev = "CRITICAL"
						} else if c.score >= 7.0 {
							sev = "HIGH"
						} else if c.score >= 4.0 {
							sev = "MEDIUM"
						}
						engagement.LogFinding(eng.ID, "scanner", host.IP,
							fmt.Sprintf("%s on port %d/%s — %s", c.id, p.Port, p.Proto, svc),
							c.desc, sev, c.id)
						if sev == "CRITICAL" {
							notify.Fire(notify.EventFindingCritical,
								fmt.Sprintf("Critical CVE on %s", host.IP),
								fmt.Sprintf("%s — %s on port %d/%s (score %.1f)", c.id, svc, p.Port, p.Proto, c.score))
						}
					}
				}
			}
		}
	}

	// Save discovered hosts to target inventory
	if eng != nil {
		for _, host := range scan.Hosts {
			if host.IP == "" {
				continue
			}
			var ports []string
			for _, p := range host.Ports {
				ports = append(ports, fmt.Sprintf("%d/%s", p.Port, p.Proto))
			}
			targets.Save(eng.ID, host.IP, host.MAC, host.OS, ports)
		}

		// Show network map
		fmt.Println()
		fmt.Print(targets.NetworkMap(eng.ID))
	}

	fmt.Println()
	ui.Divider()
	ui.Success("Scan complete.")
	if eng != nil {
		ui.Info(fmt.Sprintf("Hosts saved to target inventory (%d total). Findings logged.", targets.Count(eng.ID)))
	}
	ui.PressEnter()
	return nil
}

type cveResult struct {
	id       string
	score    float64
	severity string
	desc     string
}

func lookupCVE(product, version string) []cveResult {
	keyword := strings.ReplaceAll(product+" "+version, " ", "+")
	url := fmt.Sprintf("https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=%s&resultsPerPage=3", keyword)

	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	var nvd nvdResponse
	if err := json.Unmarshal(body, &nvd); err != nil {
		return nil
	}

	var results []cveResult
	for _, v := range nvd.Vulnerabilities {
		r := cveResult{id: v.Cve.ID}
		for _, d := range v.Cve.Descriptions {
			if d.Lang == "en" {
				r.desc = d.Value
			}
		}
		if len(v.Cve.Metrics.CvssMetricV31) > 0 {
			r.score = v.Cve.Metrics.CvssMetricV31[0].CvssData.BaseScore
			r.severity = v.Cve.Metrics.CvssMetricV31[0].CvssData.BaseSeverity
		}
		results = append(results, r)
	}
	return results
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}
