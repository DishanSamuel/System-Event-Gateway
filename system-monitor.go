package main

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"log/syslog"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

var (
	token string
	url   string
)

func init() {
	// Route logs to systemd journal first
	sysLog, err := syslog.New(syslog.LOG_NOTICE|syslog.LOG_DAEMON, "sys-monitor")
	if err == nil {
		log.SetOutput(sysLog)
	}

	// Pull secrets from system environment
	envToken := os.Getenv("NTFY_TOKEN")
	envTopic := os.Getenv("NTFY_TOPIC_SYS")
	envDomain := os.Getenv("NTFY_DOMAIN")

	if envToken == "" || envTopic == "" || envDomain == "" {
		log.Fatal("FATAL: Missing required environment variables (NTFY_TOKEN, NTFY_TOPIC, NTFY_DOMAIN)")
	}

	token = envToken
	url = fmt.Sprintf("https://%s/%s", envDomain, envTopic)
}

func sendAlert(msg, priority, tags string) {
	client := &http.Client{Timeout: 5 * time.Second}
	req, err := http.NewRequest("POST", url, bytes.NewBufferString(msg))
	if err != nil {
		log.Printf("Request build error: %v", err)
		return
	}

	req.Header.Set("Authorization", token)
	req.Header.Set("Priority", priority)
	req.Header.Set("Tags", tags)

	resp, err := client.Do(req)
	if err != nil {
		log.Printf("Network failure: %v", err)
		return
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	log.Printf("Dispatched '%s' | HTTP %d | Response: %s", msg, resp.StatusCode, string(body))
}

func checkCPU() {
	cores := runtime.NumCPU()
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		log.Printf("Failed to read loadavg: %v", err)
		return
	}

	fields := strings.Fields(string(data))
	if len(fields) > 0 {
		load1, err := strconv.ParseFloat(fields[0], 64)
		if err == nil && load1 > float64(cores) {
			sendAlert(fmt.Sprintf("High CPU Load: %.2f (Cores: %d)", load1, cores), "high", "fire")
		}
	}
}

func checkOOM() {
	cmd := exec.Command("/usr/bin/journalctl", "-k", "--since", "1 minute ago")
	out, err := cmd.Output()
	if err != nil {
		log.Printf("Journalctl execution failed: %v", err)
		return
	}

	if strings.Contains(strings.ToLower(string(out)), "out of memory") {
		sendAlert("System OOM Event Detected!", "urgent", "rotating_light")
	}
}

func main() {
	// Manual test override
	if len(os.Args) > 1 && os.Args[1] == "-test" {
		sendAlert("System Monitor Test Payload", "default", "white_check_mark")
		return
	}

	checkCPU()
	checkOOM()
}
