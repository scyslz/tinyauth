package service_test

import (
	"testing"

	"github.com/steveiliop56/ding"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tinyauthapp/tinyauth/internal/service"
)

func TestRelayService_CreateAndConsume(t *testing.T) {
	dg := ding.New(t.Context())

	relay := service.NewRelayService(service.RelayServiceInput{
		Ding: dg,
		Ctx:  t.Context(),
	})

	token, err := relay.Create("session-uuid", "b.com")
	require.NoError(t, err)
	assert.NotEmpty(t, token)

	ticket, ok := relay.Consume(token)
	require.True(t, ok)
	assert.Equal(t, "session-uuid", ticket.SessionUUID)
	assert.Equal(t, "b.com", ticket.Domain)

	t.Run("ticket is single use", func(t *testing.T) {
		_, ok := relay.Consume(token)
		assert.False(t, ok)
	})

	t.Run("unknown ticket is rejected", func(t *testing.T) {
		_, ok := relay.Consume("does-not-exist")
		assert.False(t, ok)
	})
}

func TestRelayService_TicketsAreIsolated(t *testing.T) {
	dg := ding.New(t.Context())

	relay := service.NewRelayService(service.RelayServiceInput{
		Ding: dg,
		Ctx:  t.Context(),
	})

	first, err := relay.Create("session-one", "b.com")
	require.NoError(t, err)

	second, err := relay.Create("session-two", "c.com")
	require.NoError(t, err)

	assert.NotEqual(t, first, second)

	firstTicket, ok := relay.Consume(first)
	require.True(t, ok)
	assert.Equal(t, "session-one", firstTicket.SessionUUID)

	secondTicket, ok := relay.Consume(second)
	require.True(t, ok)
	assert.Equal(t, "session-two", secondTicket.SessionUUID)
	assert.Equal(t, "c.com", secondTicket.Domain)
}
