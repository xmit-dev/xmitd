.PHONY: deploy
deploy:
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o xbind .
	rsync -aP xbind x0: && ssh x0 'bash -c "install xbind /usr/local/bin/xbind && systemctl restart xbind"'
	rsync -aP xbind x1: && ssh x1 'bash -c "install xbind /usr/local/bin/xbind && systemctl restart xbind"'
	rsync -aP xbind x2: && ssh x2 'bash -c "install xbind /usr/local/bin/xbind && systemctl restart xbind"'
