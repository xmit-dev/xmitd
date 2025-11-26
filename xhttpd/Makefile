.PHONY: local deploy
local:
	XMIT_DOMAIN=lh.xmit.dev ZEROPW_DOMAIN=lh.xmit.dev XMIT_ETCD=http://lh.xmit.dev:2379 UNSAFE_SHUTDOWN=1 go run . -http-port 8080 -https-port 8443
deploy:
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o xhttpd .
	rsync -aP xhttpd x0: && ssh x0 'bash -c "install xhttpd /usr/local/bin/xhttpd && systemctl daemon-reload && systemctl restart xhttpd"'
	./health_check.sh x0.xmit.dev
	rsync -aP xhttpd x1: && ssh x1 'bash -c "install xhttpd /usr/local/bin/xhttpd && systemctl daemon-reload && systemctl restart xhttpd"'
	./health_check.sh x1.xmit.dev
	rsync -aP xhttpd x2: && ssh x2 'bash -c "install xhttpd /usr/local/bin/xhttpd && systemctl daemon-reload && systemctl restart xhttpd"'
	./health_check.sh x2.xmit.dev
