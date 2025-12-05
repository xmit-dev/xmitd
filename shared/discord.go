package shared

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"time"
)

var DiscordWebhookURL string

func init() {
	DiscordWebhookURL = os.Getenv("DISCORD_WEBHOOK_URL")
}

type discordMessage struct {
	Content string `json:"content"`
}

func SendDiscordNotification(message string) error {
	if DiscordWebhookURL == "" {
		Logger.Warn("DISCORD_WEBHOOK_URL not set, skipping notification")
		return nil
	}

	msg := discordMessage{Content: message}
	body, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("failed to marshal discord message: %v", err)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Post(DiscordWebhookURL, "application/json", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("failed to send discord notification: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return fmt.Errorf("discord webhook returned status %d", resp.StatusCode)
	}

	return nil
}

func CertPausedNotification(domain string, failureCount int, lastError string) string {
	return fmt.Sprintf(
		"🚨 **Certificate issuance paused for `%s`**\n"+
			"Failed %d times. Last error: %s\n"+
			"To unpause: https://%s/api/unpause/%s",
		domain, failureCount, lastError, OurDomain, domain,
	)
}

func AccountCreatedNotification(userID uint64) string {
	return fmt.Sprintf("👤 **New account created**\nUser ID: %d", userID)
}

func SiteDeployedNotification(domain string, launchID, siteID uint64) string {
	return fmt.Sprintf(
		"🚀 **Site deployed**\nDomain: `%s`\nLaunch #%d (Site #%d)",
		domain, launchID, siteID,
	)
}

func TicketStatusNotification(ticketID uint64, title string, oldStatus, newStatus string) string {
	return fmt.Sprintf(
		"🎫 **Ticket #%d status changed**\n`%s`\n%s → %s\nhttps://%s/helpdesk/%d",
		ticketID, title, oldStatus, newStatus, OurDomain, ticketID,
	)
}

func TicketCreatedNotification(ticketID uint64, title string, teamID uint64) string {
	return fmt.Sprintf(
		"🎫 **New ticket #%d**\n`%s`\nTeam #%d\nhttps://%s/helpdesk/%d",
		ticketID, title, teamID, OurDomain, ticketID,
	)
}

func TicketMessageNotification(ticketID uint64, title string, isAdmin bool, userName string) string {
	role := "Customer"
	if isAdmin {
		role = "Support"
	}
	return fmt.Sprintf(
		"💬 **New message on ticket #%d**\n`%s`\nFrom: %s (%s)\nhttps://%s/helpdesk/%d",
		ticketID, title, userName, role, OurDomain, ticketID,
	)
}

func TicketDeletedNotification(ticketID uint64, title string) string {
	return fmt.Sprintf(
		"🗑️ **Ticket #%d deleted**\n`%s`",
		ticketID, title,
	)
}
