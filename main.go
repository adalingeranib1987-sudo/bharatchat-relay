package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
)

type wsClient struct {
	conn *websocket.Conn
	mu   sync.Mutex
}

func (c *wsClient) SendJSON(v any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn.WriteJSON(v)
}

type Channel struct {
	ID              string `json:"id"`
	Handle          string `json:"handle"`
	Title           string `json:"title"`
	Description     string `json:"description"`
	OwnerUserID     string `json:"owner_user_id"`
	IsPaid          bool   `json:"is_paid"`
	MonthlyPriceINR int    `json:"monthly_price_inr"`
}

type ChannelPost struct {
	ID            string `json:"id"`
	ChannelID     string `json:"channel_id"`
	AuthorUserID  string `json:"author_user_id"`
	Body          string `json:"body"`
	ReplyToPostID string `json:"reply_to_post_id,omitempty"`
	CreatedAtMs   int64  `json:"created_at_ms"`
}

var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return true },
}

func main() {
	hub := NewBlindRelayHub()
	var channelsMu sync.RWMutex
	channels := make(map[string]Channel)
	posts := make(map[string][]ChannelPost)

	mux := http.NewServeMux()

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "region": "ap-south-1"})
	})

	// Unique @username generation, registration, and live user search
	mux.HandleFunc("/api/v1/users/generate", func(w http.ResponseWriter, r *http.Request) {
		adjectives := []string{"swift", "nova", "arya", "veer", "kiran", "tejas", "indra", "vayu"}
		for i := 0; i < 10; i++ {
			candidate := fmt.Sprintf("%s_%04d", adjectives[rand.Intn(len(adjectives))], 1000+rand.Intn(9000))
			if hub.IsUsernameAvailable(candidate) {
				writeJSON(w, http.StatusOK, map[string]string{"username": candidate})
				return
			}
		}
		writeJSON(w, http.StatusOK, map[string]string{"username": "user_" + uuid.NewString()[:6]})
	})

	mux.HandleFunc("/api/v1/users/register", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Username    string `json:"username"`
			DisplayName string `json:"display_name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		prof, err := hub.RegisterUniqueUsername(req.Username, req.DisplayName)
		if err != nil {
			status := http.StatusConflict
			if err == ErrInvalidUsername {
				status = http.StatusBadRequest
			}
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, prof)
	})

	mux.HandleFunc("/api/v1/users/search", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		exclude := r.URL.Query().Get("exclude")
		results := hub.SearchUsernames(q, exclude)
		if results == nil {
			results = []UserProfile{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"users": results})
	})

	// Slice 1: Phone OTP Auth + SHA-256 Contact Discovery
	mux.HandleFunc("/api/v1/auth/otp/request", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			PhoneE164 string `json:"phone_e164"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.PhoneE164 == "" {
			http.Error(w, "invalid phone_e164", http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"otp_sent": true, "dev_hint": "123456"})
	})

	mux.HandleFunc("/api/v1/auth/otp/verify", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			PhoneE164 string `json:"phone_e164"`
			OTP       string `json:"otp"`
			Username  string `json:"username"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.OTP != "123456" {
			http.Error(w, "invalid otp", http.StatusUnauthorized)
			return
		}
		userID := uuid.NewString()
		sum := sha256.Sum256([]byte(strings.TrimSpace(req.PhoneE164)))
		phoneHash := hex.EncodeToString(sum[:])
		hub.RegisterUserPhoneHash(phoneHash, userID)

		writeJSON(w, http.StatusOK, map[string]any{
			"user_id":      userID,
			"phone_sha256": phoneHash,
			"username":     req.Username,
			"token":        "dev-jwt-" + userID,
		})
	})

	mux.HandleFunc("/api/v1/contacts/discover", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Hashes []string `json:"hashes"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"matches": hub.DiscoverContacts(req.Hashes)})
	})

	// Slice 1: Signal/vodozemac Pre-Key Bundle Upload & Fetch
	mux.HandleFunc("/api/v1/keys/prekey-upload", func(w http.ResponseWriter, r *http.Request) {
		var bundle PreKeyBundle
		if err := json.NewDecoder(r.Body).Decode(&bundle); err != nil {
			http.Error(w, "invalid bundle", http.StatusBadRequest)
			return
		}
		hub.UploadPreKeyBundle(bundle)
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})

	mux.HandleFunc("/api/v1/keys/bundle", func(w http.ResponseWriter, r *http.Request) {
		userID := r.URL.Query().Get("user_id")
		devStr := r.URL.Query().Get("device_id")
		devID, _ := strconv.ParseUint(devStr, 10, 32)
		if devID == 0 {
			devID = 1
		}
		b, err := hub.ConsumePreKeyBundle(userID, uint32(devID))
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, b)
	})

	// Slice 2: Blind Relay WebSocket (/ws?user_id=...&device_id=1)
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		userID := r.URL.Query().Get("user_id")
		devStr := r.URL.Query().Get("device_id")
		devID, _ := strconv.ParseUint(devStr, 10, 32)
		if userID == "" || devID == 0 {
			http.Error(w, "missing user_id or device_id", http.StatusBadRequest)
			return
		}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		client := &wsClient{conn: conn}
		hub.ConnectDevice(userID, uint32(devID), client)
		defer func() {
			hub.DisconnectDevice(userID, uint32(devID))
			_ = conn.Close()
		}()

		for {
			var env WsEnvelope
			if err := conn.ReadJSON(&env); err != nil {
				break
			}
			switch env.Type {
			case "e2ee.message_send":
				var msg E2eeMessageSend
				if err := json.Unmarshal(env.Payload, &msg); err == nil {
					hub.RouteE2eeMessage(msg)
				}
			case "ack.delivered":
				var ack AckDelivered
				if err := json.Unmarshal(env.Payload, &ack); err == nil {
					hub.AcknowledgeDelivered(ack)
				}
			}
		}
	})

	// Slice 3: Encrypted Media Upload Init (Presigned R2 / MinIO URL)
	mux.HandleFunc("/api/v1/media/upload-init", func(w http.ResponseWriter, r *http.Request) {
		objectKey := "enc-media/" + uuid.NewString() + ".bin"
		writeJSON(w, http.StatusOK, map[string]string{
			"object_key": objectKey,
			"upload_url": "http://localhost:9000/bharatchat-media/" + objectKey,
		})
	})

	// Slice 4: Broadcast Channels + UPI Monetization Webhook
	mux.HandleFunc("/api/v1/channels", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			var ch Channel
			if err := json.NewDecoder(r.Body).Decode(&ch); err != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			ch.ID = uuid.NewString()
			channelsMu.Lock()
			channels[ch.ID] = ch
			channelsMu.Unlock()
			writeJSON(w, http.StatusCreated, ch)
			return
		}
		q := strings.ToLower(r.URL.Query().Get("q"))
		channelsMu.RLock()
		var list []Channel
		for _, ch := range channels {
			if q == "" || strings.Contains(strings.ToLower(ch.Title), q) || strings.Contains(strings.ToLower(ch.Handle), q) {
				list = append(list, ch)
			}
		}
		channelsMu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{"channels": list})
	})

	mux.HandleFunc("/api/v1/channels/posts", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			var p ChannelPost
			if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			p.ID = uuid.NewString()
			p.CreatedAtMs = time.Now().UnixMilli()
			channelsMu.Lock()
			posts[p.ChannelID] = append(posts[p.ChannelID], p)
			channelsMu.Unlock()
			writeJSON(w, http.StatusCreated, p)
			return
		}
		cid := r.URL.Query().Get("channel_id")
		channelsMu.RLock()
		list := posts[cid]
		channelsMu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{"posts": list})
	})

	mux.HandleFunc("/api/v1/payments/upi/webhook", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sig := r.Header.Get("X-Razorpay-Signature")
		secret := os.Getenv("RAZORPAY_WEBHOOK_SECRET")
		if secret == "" {
			secret = "bharatchat_dev_upi_secret"
		}
		if !VerifyRazorpayWebhook(body, sig, secret) {
			http.Error(w, "invalid signature", http.StatusUnauthorized)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"subscription_status": "active"})
	})

	addr := ":8080"
	if p := os.Getenv("PORT"); p != "" {
		addr = ":" + p
	}
	log.Printf("BharatChat Go Blind-Relay Server listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, mux))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
