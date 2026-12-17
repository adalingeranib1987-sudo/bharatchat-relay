package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"
)

// WsEnvelope mirrors proto/bharatchat.proto for JSON/WebSocket transport.
type WsEnvelope struct {
	EventID     string          `json:"event_id"`
	Type        string          `json:"type"` // e2ee.prekey_upload | e2ee.message_send | e2ee.device_link | channel.post | ack.delivered | ack.read
	TimestampMs int64           `json:"timestamp_ms"`
	Payload     json.RawMessage `json:"payload"`
}

type E2eeMessageSend struct {
	MessageID          string `json:"message_id"`
	SenderUserID       string `json:"sender_user_id"`
	SenderDeviceID     uint32 `json:"sender_device_id"`
	RecipientUserID    string `json:"recipient_user_id"`
	RecipientDeviceID  uint32 `json:"recipient_device_id"`
	CiphertextB64      string `json:"ciphertext_b64"`
	MessageType        uint32 `json:"message_type"`
	EphemeralTTLSec    uint32 `json:"ephemeral_ttl_seconds,omitempty"`
	ReplyToMessageID   string `json:"reply_to_message_id,omitempty"`
}

type AckDelivered struct {
	MessageID         string `json:"message_id"`
	RecipientUserID   string `json:"recipient_user_id"`
	RecipientDeviceID uint32 `json:"recipient_device_id"`
	DeliveredAtMs     int64  `json:"delivered_at_ms"`
}

type PreKeyBundle struct {
	UserID                string   `json:"user_id"`
	DeviceID              uint32   `json:"device_id"`
	IdentityCurve25519B64 string   `json:"identity_curve25519_b64"`
	IdentityEd25519B64    string   `json:"identity_ed25519_b64"`
	OneTimeKeysB64        []string `json:"one_time_keys_b64"`
}

type ConsumedBundle struct {
	UserID                string `json:"user_id"`
	DeviceID              uint32 `json:"device_id"`
	IdentityCurve25519B64 string `json:"identity_curve25519_b64"`
	IdentityEd25519B64    string `json:"identity_ed25519_b64"`
	OneTimeKeyB64         string `json:"one_time_key_b64"`
}

type DeviceKey struct {
	UserID   string
	DeviceID uint32
}

type ConnSender interface {
	SendJSON(v any) error
}

type UserProfile struct {
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
	CreatedAtMs int64  `json:"created_at_ms"`
}

// BlindRelayHub routes opaque E2EE ciphertexts between devices without ever inspecting payloads.
type BlindRelayHub struct {
	mu          sync.RWMutex
	conns       map[DeviceKey]ConnSender
	pending     map[DeviceKey][]E2eeMessageSend
	bundles     map[DeviceKey]*PreKeyBundle
	phoneHashes map[string]string      // sha256(phone) -> user_id
	usernames   map[string]UserProfile // lowercase username -> profile
}

func NewBlindRelayHub() *BlindRelayHub {
	return &BlindRelayHub{
		conns:       make(map[DeviceKey]ConnSender),
		pending:     make(map[DeviceKey][]E2eeMessageSend),
		bundles:     make(map[DeviceKey]*PreKeyBundle),
		phoneHashes: make(map[string]string),
		usernames:   make(map[string]UserProfile),
	}
}

var ErrUsernameTaken = errors.New("username already taken")
var ErrInvalidUsername = errors.New("username must be 3-24 chars (a-z, 0-9, _)")

func normalizeUsername(u string) (string, bool) {
	u = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(u), "@"))
	if len(u) < 3 || len(u) > 24 {
		return "", false
	}
	for _, r := range u {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_') {
			return "", false
		}
	}
	return u, true
}

// RegisterUniqueUsername reserves a globally unique @username.
func (h *BlindRelayHub) RegisterUniqueUsername(rawUsername, displayName string) (UserProfile, error) {
	u, ok := normalizeUsername(rawUsername)
	if !ok {
		return UserProfile{}, ErrInvalidUsername
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, exists := h.usernames[u]; exists {
		return UserProfile{}, ErrUsernameTaken
	}
	if strings.TrimSpace(displayName) == "" {
		displayName = u
	}
	prof := UserProfile{
		Username:    u,
		DisplayName: strings.TrimSpace(displayName),
		CreatedAtMs: time.Now().UnixMilli(),
	}
	h.usernames[u] = prof
	return prof, nil
}

// IsUsernameAvailable checks whether a handle is free.
func (h *BlindRelayHub) IsUsernameAvailable(rawUsername string) bool {
	u, ok := normalizeUsername(rawUsername)
	if !ok {
		return false
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	_, exists := h.usernames[u]
	return !exists
}

// SearchUsernames finds registered users matching query q.
func (h *BlindRelayHub) SearchUsernames(q string, exclude string) []UserProfile {
	q = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(q), "@"))
	exclude = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(exclude), "@"))
	h.mu.RLock()
	defer h.mu.RUnlock()
	var results []UserProfile
	for u, prof := range h.usernames {
		if u == exclude {
			continue
		}
		if q == "" || strings.Contains(u, q) || strings.Contains(strings.ToLower(prof.DisplayName), q) {
			results = append(results, prof)
			if len(results) >= 30 {
				break
			}
		}
	}
	return results
}

func (h *BlindRelayHub) RegisterUserPhoneHash(phoneSHA256, userID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.phoneHashes[phoneSHA256] = userID
}

func (h *BlindRelayHub) DiscoverContacts(hashes []string) map[string]string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	matches := make(map[string]string)
	for _, hash := range hashes {
		if uid, ok := h.phoneHashes[hash]; ok {
			matches[hash] = uid
		}
	}
	return matches
}

func (h *BlindRelayHub) UploadPreKeyBundle(b PreKeyBundle) {
	h.mu.Lock()
	defer h.mu.Unlock()
	key := DeviceKey{UserID: b.UserID, DeviceID: b.DeviceID}
	copyBundle := b
	h.bundles[key] = &copyBundle
}

func (h *BlindRelayHub) ConsumePreKeyBundle(userID string, deviceID uint32) (*ConsumedBundle, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	key := DeviceKey{UserID: userID, DeviceID: deviceID}
	b, ok := h.bundles[key]
	if !ok {
		return nil, errors.New("prekey bundle not found")
	}
	var otk string
	if len(b.OneTimeKeysB64) > 0 {
		otk = b.OneTimeKeysB64[0]
		b.OneTimeKeysB64 = b.OneTimeKeysB64[1:]
	}
	return &ConsumedBundle{
		UserID:                b.UserID,
		DeviceID:              b.DeviceID,
		IdentityCurve25519B64: b.IdentityCurve25519B64,
		IdentityEd25519B64:    b.IdentityEd25519B64,
		OneTimeKeyB64:         otk,
	}, nil
}

// ConnectDevice registers a live WebSocket connection and immediately replays any queued offline ciphertexts.
func (h *BlindRelayHub) ConnectDevice(userID string, deviceID uint32, sender ConnSender) int {
	key := DeviceKey{UserID: userID, DeviceID: deviceID}
	h.mu.Lock()
	h.conns[key] = sender
	queued := append([]E2eeMessageSend(nil), h.pending[key]...)
	h.mu.Unlock()

	replayed := 0
	for _, msg := range queued {
		raw, _ := json.Marshal(msg)
		env := WsEnvelope{
			EventID:     msg.MessageID,
			Type:        "e2ee.message_send",
			TimestampMs: time.Now().UnixMilli(),
			Payload:     raw,
		}
		if err := sender.SendJSON(env); err == nil {
			replayed++
		}
	}
	return replayed
}

func (h *BlindRelayHub) DisconnectDevice(userID string, deviceID uint32) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.conns, DeviceKey{UserID: userID, DeviceID: deviceID})
}

// RouteE2eeMessage delivers immediately if online, or queues in pending_ciphertexts if offline.
func (h *BlindRelayHub) RouteE2eeMessage(msg E2eeMessageSend) (deliveredOnline bool) {
	target := DeviceKey{UserID: msg.RecipientUserID, DeviceID: msg.RecipientDeviceID}

	h.mu.Lock()
	// Always store in pending until explicit ack.delivered arrives so 2G packet loss never drops messages.
	h.pending[target] = append(h.pending[target], msg)
	sender, online := h.conns[target]
	h.mu.Unlock()

	if online && sender != nil {
		raw, _ := json.Marshal(msg)
		env := WsEnvelope{
			EventID:     msg.MessageID,
			Type:        "e2ee.message_send",
			TimestampMs: time.Now().UnixMilli(),
			Payload:     raw,
		}
		if err := sender.SendJSON(env); err == nil {
			return true
		}
	}
	return false
}

// AcknowledgeDelivered purges the ciphertext from the server immediately upon client receipt.
func (h *BlindRelayHub) AcknowledgeDelivered(ack AckDelivered) int {
	target := DeviceKey{UserID: ack.RecipientUserID, DeviceID: ack.RecipientDeviceID}
	h.mu.Lock()
	defer h.mu.Unlock()
	list := h.pending[target]
	filtered := list[:0]
	purged := 0
	for _, m := range list {
		if m.MessageID == ack.MessageID {
			purged++
			continue
		}
		filtered = append(filtered, m)
	}
	if len(filtered) == 0 {
		delete(h.pending, target)
	} else {
		h.pending[target] = filtered
	}
	return purged
}

func (h *BlindRelayHub) PendingCount(userID string, deviceID uint32) int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.pending[DeviceKey{UserID: userID, DeviceID: deviceID}])
}

// VerifyRazorpayWebhook verifies HMAC-SHA256 webhook signatures for UPI channel subscriptions.
func VerifyRazorpayWebhook(body []byte, signatureHex, secret string) bool {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	expected := hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(expected), []byte(signatureHex))
}
