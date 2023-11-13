xcert: main.go
	GOOS=linux GOARCH=arm64 go build -o xcert .
.PHONY: deploy
deploy: xcert
	rsync -aP xcert xmit0: && ssh xmit0 install xcert /usr/local/bin/xcert
	rsync -aP xcert xmit1: && ssh xmit1 install xcert /usr/local/bin/xcert
	rsync -aP xcert xmit2: && ssh xmit2 install xcert /usr/local/bin/xcert
