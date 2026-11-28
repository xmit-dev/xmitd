package storage

import (
	"context"
	"errors"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	"github.com/aws/smithy-go/ptr"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

// DeleteKeys uses S3 multi-delete on a raw bucket. Wrappers retain their
// normal per-key Delete semantics (for example, writing to a mirror).
func DeleteKeys(ctx context.Context, store Storage, keys []string) error {
	if raw, ok := store.(S3); ok && len(keys) > 1 {
		objects := make([]types.ObjectIdentifier, len(keys))
		for i := range keys {
			objects[i].Key = &keys[i]
		}
		out, err := retryWithBackoff(ctx, func() (*s3.DeleteObjectsOutput, error) {
			return raw.client.DeleteObjects(ctx, &s3.DeleteObjectsInput{
				Bucket: &raw.bucket, Delete: &types.Delete{Objects: objects},
			}, func(o *s3.Options) {
				o.APIOptions = append(o.APIOptions, smithyhttp.AddContentChecksumMiddleware)
			})
		})
		if err == nil {
			if len(out.Errors) > 0 {
				problem := out.Errors[0]
				return fmt.Errorf("S3 could not delete %v of %v keys (first error on %q: %s)", len(out.Errors), len(keys), ptr.ToString(problem.Key), ptr.ToString(problem.Code))
			}
			if len(out.Deleted) != len(keys) {
				return fmt.Errorf("S3 confirmed %d of %d deletions", len(out.Deleted), len(keys))
			}
			return nil
		}
		var apiErr smithy.APIError
		if !errors.As(err, &apiErr) || (apiErr.ErrorCode() != "NotImplemented" && apiErr.ErrorCode() != "MethodNotAllowed") {
			return err
		}
	}
	for _, key := range keys {
		if err := store.Delete(ctx, key); err != nil {
			return fmt.Errorf("deleting %s: %w", key, err)
		}
	}
	return nil
}
