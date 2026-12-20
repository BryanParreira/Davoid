// Package nmaputil runs nmap and parses its XML output into a structured
// result. Shared by any module that needs to run a scan and read back open
// ports, service versions and OS guesses, instead of each one shelling out
// to nmap and parsing its output independently.
package nmaputil

import (
	"encoding/xml"
	"fmt"
	"os"
	"os/exec"
	"time"
)

// Available reports whether nmap is on PATH.
func Available() bool {
	_, err := exec.LookPath("nmap")
	return err == nil
}

// Port is one open port discovered on a host.
type Port struct {
	Port    int
	Proto   string
	Service string
	Product string
	Version string
}

// Host is one live host discovered by the scan.
type Host struct {
	IP    string
	MAC   string
	OS    string
	Ports []Port
}

// Result is a parsed nmap scan: structured hosts plus the raw human-readable
// output nmap printed to stdout (useful for display or feeding to an LLM).
type Result struct {
	Raw   string
	Hosts []Host
}

type nmapRun struct {
	Hosts []nmapHost `xml:"host"`
}

type nmapHost struct {
	Addresses []nmapAddr     `xml:"address"`
	Ports     nmapPorts      `xml:"ports"`
	OS        nmapOS         `xml:"os"`
	Status    nmapHostStatus `xml:"status"`
}

type nmapHostStatus struct {
	State string `xml:"state,attr"`
}

type nmapAddr struct {
	Addr     string `xml:"addr,attr"`
	AddrType string `xml:"addrtype,attr"`
}

type nmapPorts struct {
	Ports []nmapPort `xml:"port"`
}

type nmapPort struct {
	Protocol string      `xml:"protocol,attr"`
	PortID   int         `xml:"portid,attr"`
	State    nmapState   `xml:"state"`
	Service  nmapService `xml:"service"`
}

type nmapState struct {
	State string `xml:"state,attr"`
}

type nmapService struct {
	Name    string `xml:"name,attr"`
	Product string `xml:"product,attr"`
	Version string `xml:"version,attr"`
}

type nmapOS struct {
	Matches []nmapOSMatch `xml:"osmatch"`
}

type nmapOSMatch struct {
	Name string `xml:"name,attr"`
}

// Run executes `nmap <args...> <target>`, parses the XML report and returns
// both the structured hosts and nmap's raw stdout/stderr text. On a run or
// parse error it still returns the raw output gathered so far, alongside
// the error.
func Run(target string, args []string) (*Result, error) {
	if !Available() {
		return nil, fmt.Errorf("nmap not found")
	}

	tmpFile := fmt.Sprintf("/tmp/davoid_scan_%d.xml", time.Now().UnixNano())
	defer os.Remove(tmpFile)

	cmdArgs := append(append([]string{}, args...), "-oX", tmpFile, target)
	cmd := exec.Command("nmap", cmdArgs...)
	out, err := cmd.CombinedOutput()
	raw := string(out)
	if err != nil {
		return &Result{Raw: raw}, fmt.Errorf("nmap error: %w", err)
	}

	data, err := os.ReadFile(tmpFile)
	if err != nil {
		return &Result{Raw: raw}, fmt.Errorf("could not read scan output: %w", err)
	}

	var run nmapRun
	if err := xml.Unmarshal(data, &run); err != nil {
		return &Result{Raw: raw}, fmt.Errorf("xml parse error: %w", err)
	}

	res := &Result{Raw: raw}
	for _, h := range run.Hosts {
		if h.Status.State != "up" {
			continue
		}
		host := Host{}
		for _, a := range h.Addresses {
			switch a.AddrType {
			case "ipv4", "ipv6":
				host.IP = a.Addr
			case "mac":
				host.MAC = a.Addr
			}
		}
		if len(h.OS.Matches) > 0 {
			host.OS = h.OS.Matches[0].Name
		}
		for _, p := range h.Ports.Ports {
			if p.State.State != "open" {
				continue
			}
			host.Ports = append(host.Ports, Port{
				Port:    p.PortID,
				Proto:   p.Protocol,
				Service: p.Service.Name,
				Product: p.Service.Product,
				Version: p.Service.Version,
			})
		}
		res.Hosts = append(res.Hosts, host)
	}
	return res, nil
}

// OpenPorts flattens every open port across all hosts as "port/proto".
func (r *Result) OpenPorts() []string {
	var out []string
	for _, h := range r.Hosts {
		for _, p := range h.Ports {
			out = append(out, fmt.Sprintf("%d/%s", p.Port, p.Proto))
		}
	}
	return out
}

// ServiceMap flattens port -> "product version" (or bare service name)
// across all hosts, keyed by port number as a string.
func (r *Result) ServiceMap() map[string]string {
	out := map[string]string{}
	for _, h := range r.Hosts {
		for _, p := range h.Ports {
			svc := p.Service
			if p.Product != "" {
				svc = p.Product
				if p.Version != "" {
					svc += " " + p.Version
				}
			}
			out[fmt.Sprintf("%d", p.Port)] = svc
		}
	}
	return out
}

// PrimaryOS returns the OS guess of the first host that reported one, or
// "unknown" if none did.
func (r *Result) PrimaryOS() string {
	for _, h := range r.Hosts {
		if h.OS != "" {
			return h.OS
		}
	}
	return "unknown"
}
