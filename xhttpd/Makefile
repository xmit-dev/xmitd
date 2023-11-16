
xhttpd: api.go main.go sites.go
	GOOS=linux GOARCH=arm64 go build -o xhttpd .

.PHONY: deploy
deploy: xhttpd
	rsync -aP xhttpd xmit0: && ssh xmit0 'bash -c "install xhttpd /usr/local/bin/xhttpd && systemctl restart xhttpd"'
	rsync -aP xhttpd xmit1: && ssh xmit1 'bash -c "install xhttpd /usr/local/bin/xhttpd && systemctl restart xhttpd"'
	rsync -aP xhttpd xmit2: && ssh xmit2 'bash -c "install xhttpd /usr/local/bin/xhttpd && systemctl restart xhttpd"'
