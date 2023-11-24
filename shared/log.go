package shared

import (
	"go.uber.org/zap"
)

var (
	Logger *zap.Logger
)

func init() {
	if l, err := zap.NewProduction(zap.AddCaller()); err != nil {
		panic(err)
	} else {
		Logger = l
	}
}
