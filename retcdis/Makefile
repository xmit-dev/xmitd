.PHONY: local deploy
local:
	XMIT_ETCD=http://lh.xmit.dev:2379 go run .
deploy:
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o retcdis .
	rsync -aP retcdis x0: && ssh x0 'bash -c "install retcdis /usr/local/bin/retcdis && systemctl restart retcdis"'
	rsync -aP retcdis x1: && ssh x1 'bash -c "install retcdis /usr/local/bin/retcdis && systemctl restart retcdis"'
	rsync -aP retcdis x2: && ssh x2 'bash -c "install retcdis /usr/local/bin/retcdis && systemctl restart retcdis"'
