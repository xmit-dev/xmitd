package main

import (
	"context"
	"fmt"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/xmit-co/xmitd/encoding"
	"github.com/xmit-co/xmitd/model"
	"github.com/xmit-co/xmitd/shared"
	"go.etcd.io/etcd/api/v3/mvccpb"
	etcdc "go.etcd.io/etcd/client/v3"
)

type ticketIndexesKV struct{ etcdc.KV }

func (ticketIndexesKV) Get(_ context.Context, key string, _ ...etcdc.OpOption) (*etcdc.GetResponse, error) {
	if key != "/T/t/" {
		return nil, fmt.Errorf("unexpected read of %s", key)
	}
	return &etcdc.GetResponse{Kvs: []*mvccpb.KeyValue{
		{Key: []byte("/T/t/7")},
		{Key: []byte("/T/t/10")},
		{Key: []byte("/T/t/20")},
	}}, nil
}

func TestTicketHistoryTraversal(t *testing.T) {
	previousSupportTeam := shared.SupportTeam
	shared.SupportTeam = 7
	t.Cleanup(func() { shared.SupportTeam = previousSupportTeam })

	for _, support := range []bool{false, true} {
		t.Run(fmt.Sprintf("support=%v", support), func(t *testing.T) {
			teams := map[uint64]struct{}{10: {}}
			if support {
				teams[7] = struct{}{}
			}
			conn := &connection{
				ctx:    t.Context(),
				userID: 1,
				server: &server{etcd: &etcdc.Client{KV: ticketIndexesKV{}}},
				read:   make(map[string]*[]byte),
				subs:   make(map[string]struct{}),
			}
			put := func(key string, value any) {
				t.Helper()
				conn.subs[key] = struct{}{}
				if value == nil {
					conn.read[key] = nil
					return
				}
				b, err := encoding.Mode.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				conn.read[key] = &b
			}
			put("/u/1", model.User{ID: 1, Teams: teams})
			put("/U/1", nil)
			put("/t/7", model.Team{ID: 7})
			put("/t/10", model.Team{ID: 10})
			put("/T/t/7", nil)
			put("/T/t/10", model.TeamTickets{Tickets: map[uint64]struct{}{11: {}}})
			put("/T/t/20", model.TeamTickets{Tickets: map[uint64]struct{}{21: {}, 22: {}}})
			put("/T/open", model.OpenTickets{Tickets: map[uint64]struct{}{21: {}}})
			put("/T/11", model.Ticket{ID: 11, TeamID: 10, Status: model.TicketStatusClosed})
			put("/T/21", model.Ticket{ID: 21, TeamID: 20, Status: model.TicketStatusAwaitingSupport})
			put("/T/22", model.Ticket{ID: 22, TeamID: 20, Status: model.TicketStatusClosed})

			traverse := func() *traversal {
				t.Helper()
				tr := &traversal{ctx: t.Context(), conn: conn, seen: make(map[string]struct{}), built: make(map[string][]byte)}
				if err := tr.Of("/u/1"); err != nil {
					t.Fatal(err)
				}
				return tr
			}
			assertTicket := func(tr *traversal, id uint64, visible bool, status model.TicketStatus) {
				t.Helper()
				key, err := encoding.Mode.Marshal([]any{"T", id})
				if err != nil {
					t.Fatal(err)
				}
				b, present := tr.built[string(key)]
				if present != visible {
					t.Fatalf("ticket %d visibility = %v, want %v", id, present, visible)
				}
				if present {
					var ticket model.Ticket
					if err := cbor.Unmarshal(b, &ticket); err != nil {
						t.Fatal(err)
					}
					if ticket.Status != status {
						t.Fatalf("ticket %d status = %v, want %v", id, ticket.Status, status)
					}
				}
			}

			tr := traverse()
			assertTicket(tr, 11, true, model.TicketStatusClosed)
			assertTicket(tr, 21, support, model.TicketStatusAwaitingSupport)
			assertTicket(tr, 22, support, model.TicketStatusClosed)

			// Closing a ticket removes it from the open index, but not history.
			put("/T/21", model.Ticket{ID: 21, TeamID: 20, Status: model.TicketStatusClosed})
			put("/T/open", model.OpenTickets{})
			tr = traverse()
			assertTicket(tr, 21, support, model.TicketStatusClosed)

			// Deleted cases must disappear from history for every viewer.
			put("/T/t/10", model.TeamTickets{})
			put("/T/11", nil)
			assertTicket(traverse(), 11, false, model.TicketStatusClosed)
		})
	}
}
