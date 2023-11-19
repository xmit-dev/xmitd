.PHONY: run deploy
run:
	go build -o xhttpd .
	XMIT_DOMAIN=localhost XMIT_ETCD=http://localhost:2379 UNSAFE_SHUTDOWN=1 ./xhttpd -http-port 8080 -https-port 8443
deploy:
	GOOS=linux GOARCH=arm64 go build -o xhttpd .
	rsync -aP xhttpd xmit0: && ssh xmit0 'bash -c "install xhttpd /usr/local/bin/xhttpd && systemctl restart xhttpd"'
	rsync -aP xhttpd xmit1: && ssh xmit1 'bash -c "install xhttpd /usr/local/bin/xhttpd && systemctl restart xhttpd"'
	rsync -aP xhttpd xmit2: && ssh xmit2 'bash -c "install xhttpd /usr/local/bin/xhttpd && systemctl restart xhttpd"'
