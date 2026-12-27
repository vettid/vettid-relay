package dynamo

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"

	"github.com/vettid/vettid-relay/internal/store"
)

// quotaCond builds the counter conditions for one write: the mailbox must not
// be dead, and each capped counter must leave room for its delta.
type quotaCond struct {
	parts []string
	vals  item
}

func newQuotaCond(now time.Time) *quotaCond {
	return &quotaCond{
		parts: []string{"(attribute_not_exists(dead_at) OR dead_at > :now)"},
		vals:  item{":now": avN(ms(now))},
	}
}

// room requires attr + delta <= max (max > 0; otherwise unlimited).
func (q *quotaCond) room(attr string, delta, max int64) {
	if max <= 0 {
		return
	}
	ph := ":max_" + attr
	q.parts = append(q.parts, fmt.Sprintf("(attribute_not_exists(%s) OR %s <= %s)", attr, attr, ph))
	q.vals[ph] = avN(max - delta)
}

// issuedAt requires a token issued at iat to be no older than the
// mailbox's TokensNotBefore (nb on the counters item, set when a deletion
// tombstoned the id, §6.10). Zero iat: no token, no condition. iat is
// taken in whole seconds: k < nb is k < nb rounded up, the value
// registration reports (§6.1).
func (q *quotaCond) issuedAt(iat time.Time) {
	if iat.IsZero() {
		return
	}
	q.parts = append(q.parts, "(attribute_not_exists(nb) OR nb <= :iat)")
	q.vals[":iat"] = avN(ms(iat.Truncate(time.Second)))
}

// deadOrRevoked explains a failed counters condition from the item's old
// image: ErrNotFound for a dead mailbox (rotated past its grace, or
// deleted), ErrRevoked for a token issued before nb; nil otherwise.
func deadOrRevoked(old item, now, iat time.Time) error {
	if d, ok := getN(old, "dead_at"); ok && d <= ms(now) {
		return store.ErrNotFound
	}
	if nb, ok := getN(old, "nb"); ok && !iat.IsZero() && ms(iat.Truncate(time.Second)) < nb {
		return store.ErrRevoked
	}
	return nil
}

func (q *quotaCond) expr() *string { return aws.String(strings.Join(q.parts, " AND ")) }

// tokenCharge is the token-usage update for a deposit or blob (nil without a
// token quota, like the SQLite store).
func (s *Store) tokenCharge(mailbox string, lim store.Limits, msgs, bytes int64) *types.Update {
	if lim.TokenQuotaMsgs == nil && lim.TokenQuotaBytes == nil {
		return nil
	}
	var cond []string
	vals := item{":m": avN(msgs), ":b": avN(bytes), ":e": avN(ms(lim.TokenExpires)), ":t": avN(ttlSec(lim.TokenExpires))}
	if lim.TokenQuotaMsgs != nil {
		cond = append(cond, "(attribute_not_exists(msgs) OR msgs <= :qm)")
		vals[":qm"] = avN(*lim.TokenQuotaMsgs - msgs)
	}
	if lim.TokenQuotaBytes != nil {
		cond = append(cond, "(attribute_not_exists(bytes) OR bytes <= :qb)")
		vals[":qb"] = avN(*lim.TokenQuotaBytes - bytes)
	}
	return &types.Update{
		TableName:                 &s.cfg.Table,
		Key:                       key(mbPK(mailbox), tokenSK(lim.TokenJTI)),
		UpdateExpression:          aws.String("ADD msgs :m, bytes :b SET exp = :e, ttl_s = :t"),
		ConditionExpression:       aws.String(strings.Join(cond, " AND ")),
		ExpressionAttributeValues: vals,
	}
}

// overTokenQuota reports a charge that can never fit (checked before the
// transaction because a condition cannot express "delta > quota" on a
// missing item).
func overTokenQuota(lim store.Limits, msgs, bytes int64) bool {
	return (lim.TokenQuotaMsgs != nil && msgs > *lim.TokenQuotaMsgs) ||
		(lim.TokenQuotaBytes != nil && bytes > *lim.TokenQuotaBytes)
}

// Deposit implements store.Backend as one transaction: the counters item
// (mailbox live, quota room, ULID order), the message, the token's usage
// and, for an open token, its consumption record.
func (s *Store) Deposit(ctx context.Context, mailbox, senderSub string, payload []byte, ttl time.Duration, lim store.Limits) (store.Message, error) {
	size := int64(len(payload))
	// A delta that can never fit fails like the SQLite store would: a used
	// open token is reported first, then quota.
	overMailbox := (lim.MailboxMaxMsgs > 0 && 1 > lim.MailboxMaxMsgs) || (lim.MailboxMaxBytes > 0 && size > lim.MailboxMaxBytes)
	if overMailbox || overTokenQuota(lim, 1, size) {
		if lim.ConsumeJTI {
			if used, err := s.IsConsumed(ctx, mailbox, lim.TokenJTI); err != nil {
				return store.Message{}, err
			} else if used {
				return store.Message{}, store.ErrTokenUsed
			}
		}
		if overMailbox {
			return store.Message{}, store.ErrQuotaMailbox
		}
		return store.Message{}, store.ErrQuotaToken
	}
	after := ""
	reconciled := false
	for attempt := 0; ; attempt++ {
		now := s.now()
		id := s.newID(now, after)
		q := newQuotaCond(now)
		q.issuedAt(lim.TokenIssuedAt)
		q.parts = append(q.parts, "(attribute_not_exists(last_id) OR last_id < :id)")
		q.vals[":id"] = avS(id)
		q.room("msgs", 1, lim.MailboxMaxMsgs)
		q.room("bytes", size, lim.MailboxMaxBytes)
		q.vals[":one"], q.vals[":size"] = avN(1), avN(size)
		exp := now.Add(ttl)
		items := []types.TransactWriteItem{
			{Update: &types.Update{
				TableName:                           &s.cfg.Table,
				Key:                                 key(mbPK(mailbox), skStats),
				UpdateExpression:                    aws.String("SET last_id = :id, v = if_not_exists(v, :zero) + :one ADD msgs :one, bytes :size"),
				ConditionExpression:                 q.expr(),
				ExpressionAttributeValues:           withZero(q.vals),
				ReturnValuesOnConditionCheckFailure: types.ReturnValuesOnConditionCheckFailureAllOld,
			}},
			{Put: &types.Put{
				TableName: &s.cfg.Table,
				Item: item{
					"pk": avS(mbPK(mailbox)), "sk": avS(msgSK(id)),
					"sz": avN(size), "dep": avN(ms(now)), "exp": avN(ms(exp)), "ttl_s": avN(ttlSec(exp)),
					"sender": avS(senderSub), "jti": avS(lim.TokenJTI), "payload": avB(payload),
				},
				ConditionExpression: aws.String("attribute_not_exists(sk)"),
			}},
		}
		tokIdx, useIdx := -1, -1
		if u := s.tokenCharge(mailbox, lim, 1, size); u != nil {
			tokIdx = len(items)
			items = append(items, types.TransactWriteItem{Update: u})
		}
		if lim.ConsumeJTI {
			useIdx = len(items)
			items = append(items, types.TransactWriteItem{Put: &types.Put{
				TableName: &s.cfg.Table,
				Item: item{
					"pk": avS(mbPK(mailbox)), "sk": avS(consumedSK(lim.TokenJTI)),
					"exp": avN(ms(lim.TokenExpires)), "ttl_s": avN(ttlSec(lim.TokenExpires)),
				},
				ConditionExpression:       aws.String("attribute_not_exists(sk) OR exp <= :now"),
				ExpressionAttributeValues: item{":now": avN(ms(now))},
			}})
		}
		_, err := s.cfg.DB.TransactWriteItems(ctx, &dynamodb.TransactWriteItemsInput{TransactItems: items})
		if err == nil {
			return store.Message{ID: id, Mailbox: mailbox, Sender: senderSub, TokenJTI: lim.TokenJTI, Payload: payload, DepositedAt: now.UTC()}, nil
		}
		r := txReasons(err)
		if r == nil {
			return store.Message{}, err
		}
		const ccf = "ConditionalCheckFailed"
		switch {
		case reasonCode(r, useIdx) == ccf:
			return store.Message{}, store.ErrTokenUsed
		case reasonCode(r, tokIdx) == ccf && reasonCode(r, 0) != ccf:
			return store.Message{}, store.ErrQuotaToken
		case reasonCode(r, 0) == ccf:
			old := r[0].Item
			if err := deadOrRevoked(old, now, lim.TokenIssuedAt); err != nil {
				return store.Message{}, err
			}
			if last := getS(old, "last_id"); last >= id {
				after = last // lost the ordering race: retry with a later ULID
				continue
			}
			// Quota. The counters may include acked-in-flight or expired
			// messages: recompute once, then decide.
			if !reconciled {
				reconciled = true
				if ok, err := s.reconcile(ctx, mailbox, kindMsgs); err != nil {
					return store.Message{}, err
				} else if ok {
					continue
				}
			}
			return store.Message{}, store.ErrQuotaMailbox
		case reasonCode(r, 1) == ccf:
			after = id // ULID collision (practically impossible)
			continue
		}
		if !isConflict(r) || attempt >= maxTxAttempts {
			return store.Message{}, fmt.Errorf("dynamo: deposit: %w", err)
		}
		if err := backoff(ctx, attempt); err != nil {
			return store.Message{}, err
		}
	}
}

// Collect implements store.Backend. One strongly consistent query walks the
// mailbox's lease items (L#, which sort first) and then its messages (M#) in
// ULID order; each candidate is leased with a conditional write, so two
// collectors — on any processes — never hold the same message at once.
func (s *Store) Collect(ctx context.Context, mailbox string, max int, visibility time.Duration) ([]store.Message, time.Time, error) {
	return s.CollectRange(ctx, mailbox, "", "", max, visibility)
}

// CollectRange implements store.Backend. Without bounds it is the one
// query described at Collect. With bounds the same walk is two queries,
// each a key condition: the lease items of the range, then its messages
// (the sort keys L#<id> and M#<id> order like the ids). Deposits give
// every message an id above the mailbox's last (see newID), so a range
// that starts after an id holds exactly the messages deposited after it.
//
// An answer with fewer than max messages says that no other message was
// there to be leased: owners take it for a drained mailbox. So a collect
// never gives a short batch when it knows better:
//   - When another collector leased a candidate first and the walk stopped
//     at max, messages past them were never tried: it walks again for the
//     rest (the lost ones are now leased, so each walk reaches further).
//     After collectPasses walks in a row without a message, or half the
//     visibility timeout, it reports store.ErrContended.
//   - A lease write that fails for another reason, its repeats included,
//     fails the whole collect.
//
// Both ways out first give back the leases this collect holds or may hold
// (release): else the owner's next collect, within the visibility
// timeout, would be short while those messages are still here.
func (s *Store) CollectRange(ctx context.Context, mailbox, after, upTo string, max int, visibility time.Duration) ([]store.Message, time.Time, error) {
	var tag [16]byte
	if _, err := rand.Read(tag[:]); err != nil {
		return nil, time.Time{}, err
	}
	by := avB(tag[:])
	var got []store.Message
	began := s.now()
	for empty := 0; ; {
		p, err := s.collectPass(ctx, mailbox, after, upTo, max, got, visibility, by)
		got = append(got, p.won...)
		if err != nil {
			s.release(ctx, mailbox, append(got, p.unsure...), by)
			return nil, time.Time{}, err
		}
		if !p.contended {
			if len(got) > 0 {
				sort.Slice(got, func(i, j int) bool { return got[i].ID < got[j].ID })
				return got, time.Time{}, nil
			}
			return nil, p.nextAt, nil
		}
		if len(p.won) > 0 {
			empty = 0
		} else {
			empty++
		}
		// Half the visibility timeout bounds the walks together: past it,
		// the first ones' leases could end before the answer is out.
		if empty >= collectPasses || s.now().Sub(began) >= visibility/2 {
			s.release(ctx, mailbox, got, by)
			return nil, time.Time{}, store.ErrContended
		}
	}
}

// collectPasses bounds the walks in a row of one collect that lose every
// candidate to other collectors.
const collectPasses = 4

// leaseAttempts is how often one lease write is made when it fails other
// than by its condition (on top of the SDK's own retries).
const leaseAttempts = 3

// leaseWorkers bounds a collect's concurrent lease writes.
const leaseWorkers = 16

// releaseTimeout bounds giving leases back; the caller may be gone.
const releaseTimeout = 2 * time.Second

// pass is what one walk of CollectRange found.
type pass struct {
	won       []store.Message // leased by this collect
	unsure    []store.Message // the lease write failed: it may still be there
	nextAt    time.Time       // with none won: the next possible visibility
	contended bool            // it stopped at max and lost at least one candidate
}

// lease writes this collect's lease (by) of message id. The condition lets
// a write that was made, but whose answer was lost, be repeated: without
// it the repeat reads as another collector's lease.
func (s *Store) lease(ctx context.Context, mailbox, id string, now, until time.Time, by types.AttributeValue) error {
	for attempt := 1; ; attempt++ {
		_, err := s.cfg.DB.PutItem(ctx, &dynamodb.PutItemInput{
			TableName: &s.cfg.Table,
			Item: item{
				"pk": avS(mbPK(mailbox)), "sk": avS(leaseSK(id)), "by": by,
				"lease_until": avN(ms(until)), "ttl_s": avN(ttlSec(until.Add(time.Hour))),
			},
			ConditionExpression:       aws.String("attribute_not_exists(sk) OR lease_until <= :now OR #by = :by"),
			ExpressionAttributeNames:  map[string]string{"#by": "by"},
			ExpressionAttributeValues: item{":now": avN(ms(now)), ":by": by},
		})
		if err == nil || isCCF(err) || attempt >= leaseAttempts {
			return err
		}
		if backoff(ctx, attempt) != nil {
			return err
		}
	}
}

// release gives back this collect's (by) leases of msgs, best effort: one
// that stays ends with the visibility timeout, as when an answer is lost
// on its way to the owner.
func (s *Store) release(ctx context.Context, mailbox string, msgs []store.Message, by types.AttributeValue) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), releaseTimeout)
	defer cancel()
	each(len(msgs), func(i int) {
		for attempt := 1; ; attempt++ {
			_, err := s.cfg.DB.DeleteItem(ctx, &dynamodb.DeleteItemInput{
				TableName:                 &s.cfg.Table,
				Key:                       key(mbPK(mailbox), leaseSK(msgs[i].ID)),
				ConditionExpression:       aws.String("#by = :by"),
				ExpressionAttributeNames:  map[string]string{"#by": "by"},
				ExpressionAttributeValues: item{":by": by},
			})
			if err == nil || isCCF(err) || attempt >= leaseAttempts || backoff(ctx, attempt) != nil {
				return
			}
		}
	})
}

// each runs f(0) … f(n-1), leaseWorkers at a time, and waits for them.
func each(n int, f func(i int)) {
	var wg sync.WaitGroup
	sem := make(chan struct{}, leaseWorkers)
	for i := range n {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			f(i)
		}()
	}
	wg.Wait()
}

// collectPass is one walk and lease attempt of CollectRange, for what got
// lacks to max messages. It never takes one that is in got again, even if
// its lease has ended meanwhile. With an error, the pass still names what
// it leased.
func (s *Store) collectPass(ctx context.Context, mailbox, after, upTo string, max int, got []store.Message, visibility time.Duration, by types.AttributeValue) (p pass, err error) {
	max -= len(got)
	have := make(map[string]bool, len(got))
	for _, m := range got {
		have[m.ID] = true
	}
	// Sort-key ranges to walk, in order; BETWEEN is inclusive, so the
	// lower bound itself (the id `after`) is skipped below.
	ranges := [][2]string{{"L#", "M$"}}
	if after != "" || upTo != "" {
		lhi, mhi := "L$", "M$"
		if upTo != "" {
			lhi, mhi = leaseSK(upTo), msgSK(upTo)
		}
		ranges = [][2]string{{"L#" + after, lhi}, {"M#" + after, mhi}}
		if "L#"+after > lhi { // an empty range (after >= upTo): BETWEEN would be rejected
			return p, nil
		}
	}
	now := s.now()
	nowMS := ms(now)
	leases := map[string]int64{}
	var candidates []store.Message
	var expired []string
	var next int64
	for _, r := range ranges {
		in := &dynamodb.QueryInput{
			TableName:                 &s.cfg.Table,
			ConsistentRead:            aws.Bool(true),
			KeyConditionExpression:    aws.String("pk = :pk AND sk BETWEEN :lo AND :hi"),
			ExpressionAttributeValues: item{":pk": avS(mbPK(mailbox)), ":lo": avS(r[0]), ":hi": avS(r[1])},
			Limit:                     aws.Int32(int32(max + 16)),
		}
		if err := s.walk(ctx, in, func(it item) bool {
			sk := getS(it, "sk")
			switch {
			case after != "" && sk[2:] == after: // the bound itself
			case strings.HasPrefix(sk, "L#"):
				leases[sk[2:]] = getN0(it, "lease_until")
			case strings.HasPrefix(sk, "M#"):
				id := sk[2:]
				if have[id] {
					return true
				}
				if getN0(it, "exp") <= nowMS {
					expired = append(expired, sk)
					return true
				}
				if until := leases[id]; until > nowMS {
					if next == 0 || until < next {
						next = until
					}
					return true
				}
				if len(candidates) < max {
					candidates = append(candidates, store.Message{
						ID: id, Mailbox: mailbox, Sender: getS(it, "sender"), TokenJTI: getS(it, "jti"),
						Payload: getB(it, "payload"), DepositedAt: fromMS(getN0(it, "dep")),
					})
				}
			}
			return true
		}, func() bool { return len(candidates) < max }); err != nil {
			return p, err
		}
	}
	s.dropExpiredMessages(ctx, mailbox, expired, now)

	until := now.Add(visibility)
	errs := make([]error, len(candidates))
	each(len(candidates), func(i int) {
		errs[i] = s.lease(ctx, mailbox, candidates[i].ID, now, until, by)
	})
	lost := false
	for i, m := range candidates {
		switch {
		case errs[i] == nil:
			p.won = append(p.won, m)
		case isCCF(errs[i]): // another collector leased it first
			lost = true
		default:
			p.unsure = append(p.unsure, m)
			if err == nil {
				err = errs[i]
			}
		}
	}
	if err != nil {
		return p, err
	}
	if lost && len(candidates) == max {
		// The walk stopped at max: more may wait.
		p.contended = true
		return p, nil
	}
	if len(p.won) > 0 {
		return p, nil
	}
	// Candidates whose lease another collector won just now are leased
	// until about now+visibility (by the winner's clock): report that as
	// the next possible visibility, so a parked collector — and an empty
	// hint (api.EmptyHints) — never wait past it.
	if lost {
		l := ms(until.Add(time.Second))
		if next == 0 || l < next {
			next = l
		}
	}
	if next != 0 {
		p.nextAt = fromMS(next)
	}
	return p, nil
}

// walk runs the query page by page, handing each item to visit, for as
// long as more reports that more are wanted (checked before each page).
func (s *Store) walk(ctx context.Context, in *dynamodb.QueryInput, visit func(item) bool, more func() bool) error {
	for more() {
		out, err := s.cfg.DB.Query(ctx, in)
		if err != nil {
			return err
		}
		for _, it := range out.Items {
			visit(it)
		}
		if len(out.LastEvaluatedKey) == 0 {
			return nil
		}
		in.ExclusiveStartKey = out.LastEvaluatedKey
	}
	return nil
}

// dropExpiredMessages deletes expired messages met during a collect and
// releases their share of the mailbox counters (best effort: TTL would
// remove them eventually, and quota checks recompute if needed).
func (s *Store) dropExpiredMessages(ctx context.Context, mailbox string, sks []string, now time.Time) {
	if len(sks) > 25 {
		sks = sks[:25]
	}
	for _, sk := range sks {
		out, err := s.cfg.DB.DeleteItem(ctx, &dynamodb.DeleteItemInput{
			TableName:                 &s.cfg.Table,
			Key:                       key(mbPK(mailbox), sk),
			ConditionExpression:       aws.String("exp <= :now"),
			ExpressionAttributeValues: item{":now": avN(ms(now))},
			ReturnValues:              types.ReturnValueAllOld,
		})
		if err != nil || len(out.Attributes) == 0 {
			continue
		}
		_ = s.deleteKey(ctx, mbPK(mailbox), leaseSK(strings.TrimPrefix(sk, "M#")))
		_ = s.adjust(ctx, mailbox, map[string]int64{"msgs": -1, "bytes": -getN0(out.Attributes, "sz")})
	}
}

// Ack implements store.Backend. The delete is keyed by the mailbox, so
// another mailbox's message is never touched.
func (s *Store) Ack(ctx context.Context, mailbox, msgID string) (bool, error) {
	out, err := s.cfg.DB.DeleteItem(ctx, &dynamodb.DeleteItemInput{
		TableName:    &s.cfg.Table,
		Key:          key(mbPK(mailbox), msgSK(msgID)),
		ReturnValues: types.ReturnValueAllOld,
	})
	if err != nil {
		return false, err
	}
	if len(out.Attributes) == 0 {
		return false, nil
	}
	return true, errors.Join(
		s.deleteKey(ctx, mbPK(mailbox), leaseSK(msgID)),
		s.adjust(ctx, mailbox, map[string]int64{"msgs": -1, "bytes": -getN0(out.Attributes, "sz")}),
	)
}
