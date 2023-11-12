xcertsd: main.go
	GOOS=linux GOARCH=arm64 go build -o xcertsd .
.PHONY: deploy
deploy: xcertsd
	rsync -aP xcertsd xmit0: && ssh xmit0 'bash -c "install xcertsd /usr/local/bin/xcertsd && systemctl restart xcertsd"'
	rsync -aP xcertsd xmit1: && ssh xmit1 'bash -c "install xcertsd /usr/local/bin/xcertsd && systemctl restart xcertsd"'
	rsync -aP xcertsd xmit2: && ssh xmit2 'bash -c "install xcertsd /usr/local/bin/xcertsd && systemctl restart xcertsd"'
