package main

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"log/syslog"
	"net/http"
	"os"
	"strings"
	"time"
)

// Minimal parser to extract variables from the systemd env file
func loadSecrets(filepath string) map[string]string {
	secrets := make(map[string]string)
	data, err := os.ReadFile(filepath)
	if err != nil {
		log.Fatalf("Failed to read secret vault: %v", err)
	}

	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		// Ignore empty lines and comments
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) == 2 {
			secrets[parts[0]] = parts[1]
		}
	}
	return secrets
}

func main() {
	// Bind to syslog for debugging silent PAM failures
	sysLog, err := syslog.New(syslog.LOG_ERR|syslog.LOG_AUTH, "ssh-notify")
	if err == nil {
		log.SetOutput(sysLog)
	}

	// Exit immediately if this is not a session initialization
	if os.Getenv("PAM_TYPE") != "open_session" {
		os.Exit(0)
	}

	// Parse the centralized secret vault
	secrets := loadSecrets("/etc/sysconfig/ntfy-alerts")
	token := secrets["NTFY_TOKEN"]
	topic := secrets["NTFY_TOPIC_SSH"]
	domain := secrets["NTFY_DOMAIN"]

	if token == "" || topic == "" || domain == "" {
		log.Fatal("FATAL: Missing required secrets in vault.")
	}

	url := fmt.Sprintf("https://%s/%s", domain, topic)
	user := os.Getenv("PAM_USER")
	rhost := os.Getenv("PAM_RHOST")
	hostname, _ := os.Hostname()

	msg := fmt.Sprintf("SSH Login: %s connected from %s to %s", user, rhost, hostname)

	// Dispatch webhook
	client := &http.Client{Timeout: 5 * time.Second}
	req, err := http.NewRequest("POST", url, bytes.NewBufferString(msg))
	if err != nil {
		log.Fatalf("Request build error: %v", err)
	}

	req.Header.Set("Authorization", token)
	req.Header.Set("Title", "SSH Alert")
	req.Header.Set("Tags", "warning,skull")

	resp, err := client.Do(req)
	if err != nil {
		log.Fatalf("Network/Execution error: %v", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	log.Printf("HTTP Status: %d | Response: %s", resp.StatusCode, string(body))
}
