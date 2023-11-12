xbind: main.go
	GOOS=linux GOARCH=arm64 go build -o xbind .
.PHONY: deploy
deploy: xbind
	rsync -aP xbind xmit0: && ssh xmit0 'bash -c "install xbind /usr/local/bin/xbind && systemctl restart xbind"'
	rsync -aP xbind xmit1: && ssh xmit1 'bash -c "install xbind /usr/local/bin/xbind && systemctl restart xbind"'
	rsync -aP xbind xmit2: && ssh xmit2 'bash -c "install xbind /usr/local/bin/xbind && systemctl restart xbind"'
