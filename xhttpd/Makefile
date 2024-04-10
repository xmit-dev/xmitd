.PHONY: run deploy
run:
	go build -o xhttpd .
	XMIT_DOMAIN=lh.xmit.dev XMIT_ETCD=http://lh.xmit.dev:2379 UNSAFE_SHUTDOWN=1 ./xhttpd -http-port 8080 -https-port 8443
deploy:
	GOOS=linux GOARCH=arm64 go build -o xhttpd .
	rsync -aP xhttpd x0: && ssh x0 'bash -c "install xhttpd /usr/local/bin/xhttpd && systemctl restart xhttpd"'
	rsync -aP xhttpd x1: && ssh x1 'bash -c "install xhttpd /usr/local/bin/xhttpd && systemctl restart xhttpd"'
	rsync -aP xhttpd x2: && ssh x2 'bash -c "install xhttpd /usr/local/bin/xhttpd && systemctl restart xhttpd"'
