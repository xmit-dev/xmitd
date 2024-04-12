package etcd

import (
	"context"
	"github.com/fxamacker/cbor/v2"
	"github.com/xmit-co/xmit.co/encoding"
	etcdc "go.etcd.io/etcd/client/v3"
)

func IncAndGet(ctx context.Context, etcd *etcdc.Client, key string) (uint64, error) {
	for {
		var prevRev int64
		var next uint64
		cur, err := etcd.Get(ctx, key, etcdc.WithSerializable())
		if err != nil {
			return 0, err
		}
		kvs := cur.Kvs
		if len(kvs) > 0 {
			prevRev = kvs[0].ModRevision
			err := cbor.Unmarshal(kvs[0].Value, &next)
			if err != nil {
				return 0, err
			}
		}
		next++
		b, err := encoding.Mode.Marshal(next)
		if err != nil {
			return 0, err
		}
		resp, err := etcd.Txn(ctx).
			If(etcdc.Compare(etcdc.ModRevision(key), "=", prevRev)).
			Then(etcdc.OpPut(key, string(b))).
			Commit()
		if err != nil {
			return 0, err
		}
		if resp.Succeeded {
			return next, nil
		}
	}
}
