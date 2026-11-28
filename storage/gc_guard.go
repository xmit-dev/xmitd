package storage

import (
	"context"
	"fmt"
	"time"

	etcdc "go.etcd.io/etcd/client/v3"
	"go.etcd.io/etcd/client/v3/concurrency"
)

const (
	GCActivePrefix  = "/storage-gc/active/"
	gcChangedPrefix = "/storage-gc/changed/"
	gcSweepPrefix   = "/storage-gc/sweep/"
	MessageScope    = "m"
)

// ProtectUpload pins a site's objects (or the shared ticket message namespace)
// for the request and between stages of a deployment. The request context owns
// the keepalive. Once it ends, etcd expires the pin after an hour.
func ProtectUpload(ctx context.Context, e *etcdc.Client, scope string) (context.Context, error) {
	session, err := concurrency.NewSession(e, concurrency.WithContext(ctx), concurrency.WithTTL(int(time.Hour.Seconds())))
	if err != nil {
		return nil, err
	}
	pin := fmt.Sprintf("%s%s/%x", GCActivePrefix, scope, session.Lease())
	res, err := e.Txn(session.Ctx()).
		If(etcdc.Compare(etcdc.Version(gcSweepPrefix+scope), "=", 0)).
		Then(etcdc.OpPut(pin, "", etcdc.WithLease(session.Lease())), etcdc.OpPut(gcChangedPrefix+scope, "")).
		Commit()
	if err != nil || !res.Succeeded {
		session.Close()
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("storage collection in progress for %s, retry the upload", scope)
	}
	return session.Ctx(), nil
}

// SweepIfIdle excludes writers while deleting. The caller already skipped
// scopes pinned at snapshotRev. The durable revision also detects writers
// whose pins have expired since that snapshot.
func SweepIfIdle(ctx context.Context, e *etcdc.Client, scope string, snapshotRev int64, sweep func(context.Context) error) (bool, error) {
	session, err := concurrency.NewSession(e, concurrency.WithContext(ctx))
	if err != nil {
		return false, err
	}
	defer session.Close()
	key := gcSweepPrefix + scope
	res, err := e.Txn(session.Ctx()).
		If(etcdc.Compare(etcdc.ModRevision(gcChangedPrefix+scope), "<", snapshotRev+1),
			etcdc.Compare(etcdc.Version(key), "=", 0)).
		Then(etcdc.OpPut(key, "", etcdc.WithLease(session.Lease()))).
		Commit()
	if err != nil || !res.Succeeded {
		return false, err
	}
	return true, sweep(session.Ctx())
}
