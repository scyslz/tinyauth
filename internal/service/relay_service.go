package service

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/steveiliop56/ding"
	"github.com/tinyauthapp/tinyauth/pkg/cache"
	"go.uber.org/dig"
)

const (
	// relayTicketTTL is short-lived on purpose: a ticket only needs to survive
	// a single browser redirect chain.
	relayTicketTTL = 30 * time.Second
	relayTicketMax = 1024
)

// RelayTicket carries the data needed to project an existing session into a
// different parent domain. It never contains the session UUID in the URL:
// the UUID is looked up from the in-memory ticket on the relay endpoint.
type RelayTicket struct {
	SessionUUID string
	Domain      string
}

// RelayService manages short-lived, single-use tickets for cross-domain SSO.
// Tickets are kept in memory only so they never survive a restart and are
// never persisted to the database.
type RelayService struct {
	cache *cache.CacheStore[RelayTicket]
}

type RelayServiceInput struct {
	dig.In

	Ding *ding.Ding
	Ctx  context.Context
}

func NewRelayService(i RelayServiceInput) *RelayService {
	service := &RelayService{
		cache: cache.NewCacheStore[RelayTicket](relayTicketMax),
	}

	i.Ding.Go(func(ctx context.Context) {
		ticker := time.NewTicker(relayTicketTTL)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				service.cache.Sweep()
			case <-ctx.Done():
				return
			}
		}
	}, ding.RingMinor)

	return service
}

// Create stores a new ticket containing the session UUID and target domain,
// and returns its single-use token.
func (r *RelayService) Create(sessionUUID, domain string) (string, error) {
	tokenBytes := make([]byte, 32)

	_, err := rand.Read(tokenBytes)

	if err != nil {
		return "", fmt.Errorf("failed to generate relay ticket: %w", err)
	}

	token := hex.EncodeToString(tokenBytes)

	r.cache.WithLock(func(actions cache.CacheStoreActions[RelayTicket]) {
		actions.Set(token, RelayTicket{SessionUUID: sessionUUID, Domain: domain}, relayTicketTTL)
	})

	return token, nil
}

// Consume atomically retrieves and removes a ticket. A ticket can only be
// consumed once, which prevents replay of the redirect URL.
func (r *RelayService) Consume(token string) (RelayTicket, bool) {
	var ticket RelayTicket
	var found bool

	r.cache.WithLock(func(actions cache.CacheStoreActions[RelayTicket]) {
		ticket, found = actions.Get(token)

		if found {
			actions.Delete(token)
		}
	})

	return ticket, found
}
