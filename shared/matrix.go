package shared

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"os"
	"sync/atomic"
	"time"
)

var (
	MatrixHomeserver string
	MatrixToken      string
	MatrixRoomID     string
	matrixTxnID      atomic.Uint64
)

func init() {
	MatrixHomeserver = os.Getenv("MATRIX_HOMESERVER")
	MatrixToken = os.Getenv("MATRIX_TOKEN")
	MatrixRoomID = os.Getenv("MATRIX_ROOM_ID")
}

type matrixMessage struct {
	MsgType       string `json:"msgtype"`
	Body          string `json:"body"`
	Format        string `json:"format"`
	FormattedBody string `json:"formatted_body"`
}

func SendNotification(message string) error {
	if MatrixHomeserver == "" || MatrixToken == "" || MatrixRoomID == "" {
		Logger.Warn("Matrix config not set, skipping notification")
		return nil
	}

	txnID := matrixTxnID.Add(1)
	url := fmt.Sprintf("%s/_matrix/client/v3/rooms/%s/send/m.room.message/%d",
		MatrixHomeserver, MatrixRoomID, txnID)

	msg := matrixMessage{
		MsgType:       "m.text",
		Body:          message,
		Format:        "org.matrix.custom.html",
		FormattedBody: message,
	}
	body, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("failed to marshal matrix message: %v", err)
	}

	req, err := http.NewRequest(http.MethodPut, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("failed to create matrix request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+MatrixToken)

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("failed to send matrix notification: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return fmt.Errorf("matrix returned status %d", resp.StatusCode)
	}

	return nil
}

// Announce sends a Matrix notification, logging on failure. Use it for
// fire-and-forget sites (`go Announce(...)`): calling SendNotification directly
// in a goroutine drops the returned error, silently hiding a missing Matrix
// config or a failing send.
func Announce(message string) {
	if err := SendNotification(message); err != nil {
		Logger.Sugar().Warnf("notification failed: %v", err)
	}
}

func CertPausedNotification(domain string, failureCount int, lastError string) string {
	return fmt.Sprintf(
		"🚨 <b>Certificate issuance paused for <code>%s</code></b><br>"+
			"Failed %d times. Last error: %s<br>"+
			"To unpause: https://%s/api/unpause/%s",
		domain, failureCount, lastError, OurDomain, domain,
	)
}

func AccountCreatedNotification(userID uint64) string {
	return fmt.Sprintf("👤 <b>New account created</b><br>User ID: %d", userID)
}

func SiteDeployedNotification(domain string, siteID uint64) string {
	return fmt.Sprintf("🚀 <b>New site deployed</b><br>Domain: <code>%s</code><br>Site #%d", domain, siteID)
}

func FoundClaimedNotification(page string) string {
	link := fmt.Sprintf("https://%s/%s", FoundDomain, url.PathEscape(page))
	return fmt.Sprintf("🔎 <b>New found.as page</b><br><a href=%q>%s</a>",
		link, html.EscapeString(link))
}

func TicketStatusNotification(ticketID uint64, title string, oldStatus, newStatus string) string {
	return fmt.Sprintf(
		"🎫 <b>Ticket #%d status changed</b><br><code>%s</code><br>%s → %s<br>https://%s/helpdesk/%d",
		ticketID, title, oldStatus, newStatus, OurDomain, ticketID,
	)
}

func TicketCreatedNotification(ticketID uint64, title string, teamID uint64) string {
	return fmt.Sprintf(
		"🎫 <b>New ticket #%d</b><br><code>%s</code><br>Team #%d<br>https://%s/helpdesk/%d",
		ticketID, title, teamID, OurDomain, ticketID,
	)
}

func TicketMessageNotification(ticketID uint64, title string, isAdmin bool, userName string) string {
	role := "Customer"
	if isAdmin {
		role = "Support"
	}
	return fmt.Sprintf(
		"💬 <b>New message on ticket #%d</b><br><code>%s</code><br>From: %s (%s)<br>https://%s/helpdesk/%d",
		ticketID, title, userName, role, OurDomain, ticketID,
	)
}

func TicketDeletedNotification(ticketID uint64, title string) string {
	return fmt.Sprintf(
		"🗑️ <b>Ticket #%d deleted</b><br><code>%s</code>",
		ticketID, title,
	)
}
