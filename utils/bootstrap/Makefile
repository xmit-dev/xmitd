.PHONY: local deploy
local:
	XMIT_ETCD=http://lh.xmit.dev:2379 XMIT_DOMAIN=lh.xmit.dev go run .
deploy:
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o bootstrap .
	rsync -aP bootstrap x0:
