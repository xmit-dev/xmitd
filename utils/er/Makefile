.PHONY: local deploy
local:
	XMIT_ETCD=http://lh.xmit.dev:2379 go run .
deploy:
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o er .
	rsync -aP er x0:
